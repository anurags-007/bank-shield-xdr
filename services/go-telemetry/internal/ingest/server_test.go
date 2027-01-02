package ingest

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/config"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/spool"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

type failingForwarder struct{}

func (failingForwarder) Forward(_ context.Context, _ telemetry.Event) error {
	return errors.New("simulated outage")
}

func TestGoIngestAuthBackpressureSSRFAndDLQ(t *testing.T) {
	if err := config.ValidateForwardURL("http://169.254.169.254/latest/meta-data", true); err == nil {
		t.Fatal("expected metadata SSRF rejection")
	}
	cfg := config.DefaultConfig()
	cfg.IngestToken = "test-ingest-token-at-least-16-chars"
	cfg.SpoolDir = t.TempDir()
	cfg.QueueCapacity = 1
	cfg.WorkerCount = 1
	cfg.MaxRetries = 2

	sp, err := spool.NewDurableSpool(cfg.SpoolDir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(cfg, sp, failingForwarder{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.StartWorkers(ctx)
	defer srv.Shutdown()

	h := srv.Handler()

	// 1. Unauthenticated request rejected
	reqUnauth := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(`{"summary":"x"}`))
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recUnauth.Code)
	}

	// 2. Oversized body rejected
	huge := `{"summary":"` + strings.Repeat("a", int(cfg.MaxBodyBytes)+10) + `"}`
	reqBig := httptest.NewRequest(http.MethodPost, "/ingest", bytes.NewBufferString(huge))
	reqBig.Header.Set("Authorization", "Bearer "+cfg.IngestToken)
	recBig := httptest.NewRecorder()
	h.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", recBig.Code)
	}

	// 3. Valid event accepted, deduplicated, and sent to DLQ after retries
	body := `{"source_type":"auth_log","event_type":"LOGIN","timestamp_utc":"2026-12-30T10:00:00Z","summary":"valid login"}`
	reqOK := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(body))
	reqOK.Header.Set("Authorization", "Bearer "+cfg.IngestToken)
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", recOK.Code)
	}

	reqDup := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(body))
	reqDup.Header.Set("Authorization", "Bearer "+cfg.IngestToken)
	recDup := httptest.NewRecorder()
	h.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusOK {
		t.Fatalf("expected 200 deduplicated, got %d", recDup.Code)
	}

	time.Sleep(150 * time.Millisecond)
	if srv.dlqCount.Load() != 1 {
		t.Fatalf("expected 1 DLQ entry after failing forwarder retries, got %d", srv.dlqCount.Load())
	}

	// 4. Ephemeral port stripping for per-IP rate limiting + private IP block when allowLoopback=false
	if err := config.ValidateForwardURL("https://10.0.0.15/ingest", false); err == nil {
		t.Fatal("expected private IP SSRF rejection when allowLoopback=false")
	}
	cfgRate := config.DefaultConfig()
	cfgRate.IngestToken = "test-ingest-token-at-least-16-chars"
	cfgRate.SpoolDir = t.TempDir()
	cfgRate.RateLimitPerMin = 1
	cfgRate.MaxRetries = 0
	spRate, err := spool.NewDurableSpool(cfgRate.SpoolDir)
	if err != nil {
		t.Fatal(err)
	}
	srvRate, err := NewServer(cfgRate, spRate, failingForwarder{})
	if err != nil {
		t.Fatal(err)
	}
	// Verify MaxRetries=0 DLQ path never panics on nil lastErr
	srvRate.processEvent(ctx, telemetry.Event{EventID: "nil-err-check", Summary: "test"})
	if srvRate.dlqCount.Load() != 1 {
		t.Fatalf("expected 1 DLQ entry when MaxRetries=0, got %d", srvRate.dlqCount.Load())
	}
	hRate := srvRate.Handler()
	r1 := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(`{"summary":"r1"}`))
	r1.RemoteAddr = "198.51.100.20:41001"
	r1.Header.Set("Authorization", "Bearer "+cfgRate.IngestToken)
	w1 := httptest.NewRecorder()
	hRate.ServeHTTP(w1, r1)
	if w1.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on first request, got %d", w1.Code)
	}
	r2 := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(`{"summary":"r2"}`))
	r2.RemoteAddr = "198.51.100.20:41002"
	r2.Header.Set("Authorization", "Bearer "+cfgRate.IngestToken)
	w2 := httptest.NewRecorder()
	hRate.ServeHTTP(w2, r2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on second request from same IP with different source port, got %d", w2.Code)
	}
}

type flakyForwarder struct {
	fail      atomic.Bool
	delivered sync.Map
	count     atomic.Int64
}

func (f *flakyForwarder) Forward(_ context.Context, ev telemetry.Event) error {
	if f.fail.Load() {
		return errors.New("backend temporarily down: Bearer secret_token_xyz")
	}
	f.delivered.Store(ev.EventID, true)
	f.count.Add(1)
	return nil
}

func TestGoConfigRetryValidationCGNATAndRecoveryRace(t *testing.T) {
	badCfg := config.DefaultConfig()
	badCfg.IngestToken = "test-ingest-token-at-least-16-chars"
	badCfg.MaxRetries = -1
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected invalid negative MaxRetries rejection")
	}
	if err := config.ValidateForwardURL("https://100.64.0.5/ingest", true); err == nil {
		t.Fatal("expected CGNAT SSRF rejection")
	}
	if err := config.ValidateForwardURL("https://ok.example\\@127.0.0.1/x", false); err == nil {
		t.Fatal("expected backslash URL rejection")
	}

	// Simulate outage -> durable WAL write -> collector restart -> backend recovery
	dir := t.TempDir()
	sp1, err := spool.NewDurableSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	fwd := &flakyForwarder{}
	fwd.fail.Store(true)

	cfg := config.DefaultConfig()
	cfg.IngestToken = "test-ingest-token-at-least-16-chars"
	cfg.SpoolDir = dir
	cfg.QueueCapacity = 8
	cfg.WorkerCount = 2
	cfg.MaxRetries = 1

	srv1, err := NewServer(cfg, sp1, fwd)
	if err != nil {
		t.Fatal(err)
	}
	ctx1, cancel1 := context.WithCancel(context.Background())
	srv1.StartWorkers(ctx1)

	var wg sync.WaitGroup
	h1 := srv1.Handler()
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := `{"event_id":"restart-evt-` + string(rune('a'+idx)) + `","summary":"Bearer tok123 failed"}`
			req := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(payload))
			req.Header.Set("Authorization", "Bearer "+cfg.IngestToken)
			rec := httptest.NewRecorder()
			h1.ServeHTTP(rec, req)
		}(i)
	}
	// Exercise concurrent shutdown under active load for race safety
	time.Sleep(15 * time.Millisecond)
	cancel1()
	srv1.Shutdown()
	wg.Wait()

	// Ensure WAL retained buffered events safely across outage/shutdown
	pending, err := sp1.ReplayWAL()
	if err != nil || len(pending) == 0 {
		t.Fatalf("expected persisted WAL events on outage, err=%v len=%d", err, len(pending))
	}

	// Restart collector with backend recovered
	fwd.fail.Store(false)
	sp2, err := spool.NewDurableSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := NewServer(cfg, sp2, fwd)
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	replayed, rErr := srv2.ReplayPendingFromSpool(ctx2)
	if rErr != nil || replayed == 0 {
		t.Fatalf("expected WAL replay > 0, got replayed=%d err=%v", replayed, rErr)
	}
	srv2.StartWorkers(ctx2)
	time.Sleep(120 * time.Millisecond)
	cancel2()
	srv2.Shutdown()

	if int(fwd.count.Load()) != replayed {
		t.Fatalf("expected %d recovered events forwarded, got %d", replayed, fwd.count.Load())
	}
	lastID, cnt, chkErr := sp2.ReadCheckpoint()
	if chkErr != nil || lastID == "" || cnt == 0 {
		t.Fatalf("expected persisted checkpoint after recovery, got id=%q cnt=%d err=%v", lastID, cnt, chkErr)
	}
}

type blockingForwarder struct {
	unblock chan struct{}
}

func (b *blockingForwarder) Forward(ctx context.Context, _ telemetry.Event) error {
	select {
	case <-b.unblock:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestDefaultQueueCapacity4096Backpressure(t *testing.T) {
	cfg := config.DefaultConfig()
	if cfg.QueueCapacity != 4096 {
		t.Fatalf("expected default QueueCapacity 4096, got %d", cfg.QueueCapacity)
	}
	cfg.IngestToken = "test-ingest-token-at-least-16-chars"
	cfg.SpoolDir = t.TempDir()
	cfg.RateLimitPerMin = 10000
	cfg.WorkerCount = 1

	sp, err := spool.NewDurableSpool(cfg.SpoolDir)
	if err != nil {
		t.Fatal(err)
	}
	fwd := &blockingForwarder{unblock: make(chan struct{})}
	srv, err := NewServer(cfg, sp, fwd)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv.StartWorkers(ctx)
	defer func() {
		close(fwd.unblock)
		cancel()
		srv.Shutdown()
	}()

	h := srv.Handler()
	var accepted, throttled int
	for i := 0; i < cfg.QueueCapacity+128; i++ {
		payload := `{"event_id":"cap4096-` + time.Now().Format("150405") + `-` + string(rune('a'+(i%26))) + string(rune('a'+((i/26)%26))) + string(rune('a'+((i/676)%26))) + `","summary":"queue capacity saturation check"}`
		req := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(payload))
		req.RemoteAddr = "127.0.0.1:45000"
		req.Header.Set("Authorization", "Bearer "+cfg.IngestToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		switch rec.Code {
		case http.StatusAccepted:
			accepted++
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			throttled++
		}
	}
	if accepted == 0 || throttled == 0 {
		t.Fatalf("expected both accepted (>0) and backpressure-throttled (>0) over %d queue, got accepted=%d throttled=%d", cfg.QueueCapacity, accepted, throttled)
	}
}
