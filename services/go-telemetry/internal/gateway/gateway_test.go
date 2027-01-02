package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/spool"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

type mockSink struct {
	fail atomic.Bool
	sent atomic.Int64
}

func (m *mockSink) SendBatch(_ context.Context, _ string, _ string, events []telemetry.Event) error {
	if m.fail.Load() {
		return errors.New("downstream unavailable")
	}
	m.sent.Add(int64(len(events)))
	return nil
}

func (m *mockSink) Ready(_ context.Context) (bool, string) {
	return !m.fail.Load(), "MOCK"
}

func TestGatewayAuthSpoofIdempotencySchemaAndSpoolRecovery(t *testing.T) {
	sp, err := spool.NewDurableSpool(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sink := &mockSink{}
	cfg := DefaultConfig()
	cfg.MaxRetries = 0
	cfg.RateLimitPerMin = 50
	cfg.AgentBindings = map[string]AgentBinding{
		"bsxag_secret_alpha": {AgentID: "ag-alpha-1", OrgID: "org-alpha"},
	}

	gw := New(cfg, sp, sink)
	defer gw.Shutdown(2 * time.Second)
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	// 1. Unauthenticated request blocked with 401
	r0, err := http.Post(ts.URL+"/v1/ingest/batch", "application/json", strings.NewReader(`{"events":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	r0.Body.Close()
	if r0.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth, got %d", r0.StatusCode)
	}

	// 2. Spoofed org_id rejected with 403
	spoofBody := `{"source_name":"host-1","events":[{"org_id":"org-beta","source_type":"linux_auth","event_type":"LOGIN","summary":"spoof attempt"}]}`
	reqSpoof, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ingest/batch", strings.NewReader(spoofBody))
	reqSpoof.Header.Set("Authorization", "Bearer bsxag_secret_alpha")
	reqSpoof.Header.Set("Content-Type", "application/json")
	r1, err := http.DefaultClient.Do(reqSpoof)
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 tenant spoof block, got %d", r1.StatusCode)
	}

	// 3. Invalid schema rejected with 422
	badBody := `{"events":[{"source_type":"","event_type":"LOGIN","summary":"missing source"}]}`
	reqBad, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ingest/batch", strings.NewReader(badBody))
	reqBad.Header.Set("Authorization", "Bearer bsxag_secret_alpha")
	reqBad.Header.Set("Content-Type", "application/json")
	r2, _ := http.DefaultClient.Do(reqBad)
	r2.Body.Close()
	if r2.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 schema failure, got %d", r2.StatusCode)
	}

	// 4. Valid event accepted + duplicate retry idempotently deduplicated
	goodBody := `{"source_name":"win-collector","events":[{"event_id":"evt-fixed-1","source_type":"windows_event_log","event_type":"LOGON_FAIL","timestamp_utc":"2027-01-02T00:00:00Z","summary":"Failed logon password=secret123","metadata":{"token":"tok123"}}]}`
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ingest/batch", strings.NewReader(goodBody))
		req.Header.Set("Authorization", "Bearer bsxag_secret_alpha")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("attempt %d expected 202, got %d", i, resp.StatusCode)
		}
		if i == 1 && out["deduplicated"].(float64) != 1 {
			t.Fatalf("expected deduplicated=1 on retry, got %+v", out)
		}
	}
	time.Sleep(150 * time.Millisecond)
	if sink.sent.Load() != 1 {
		t.Fatalf("expected exactly 1 delivered event after retry dedup, got %d", sink.sent.Load())
	}

	// 5. Downstream outage -> buffered to disk WAL (zero silent loss) -> replayed on recovery
	sink.fail.Store(true)
	downBody := `{"source_name":"win-collector","events":[{"event_id":"evt-down-1","source_type":"linux_auditd","event_type":"EXECVE","timestamp_utc":"2027-01-02T00:01:00Z","summary":"exec while downstream offline"}]}`
	reqDown, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ingest/batch", bytes.NewBufferString(downBody))
	reqDown.Header.Set("Authorization", "Bearer bsxag_secret_alpha")
	reqDown.Header.Set("Content-Type", "application/json")
	rDown, _ := http.DefaultClient.Do(reqDown)
	rDown.Body.Close()
	if rDown.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 even when downstream offline (WAL buffered), got %d", rDown.StatusCode)
	}
	time.Sleep(150 * time.Millisecond)
	if gw.spooledTotal.Load() != 1 {
		t.Fatalf("expected spooledTotal=1 during downstream failure, got %d", gw.spooledTotal.Load())
	}

	sink.fail.Store(false)
	replayed, reSpooled, err := gw.FlushWAL(context.Background())
	if err != nil || replayed != 1 || reSpooled != 0 {
		t.Fatalf("expected FlushWAL recovery (1, 0, nil), got (%d, %d, %v)", replayed, reSpooled, err)
	}
	if sink.sent.Load() != 2 {
		t.Fatalf("expected total 2 delivered events after WAL replay, got %d", sink.sent.Load())
	}

	// 6. Prometheus metrics endpoint
	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	mBytes, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if !strings.Contains(string(mBytes), "bsx_gateway_events_accepted_total 2") ||
		!strings.Contains(string(mBytes), "bsx_gateway_events_deduplicated_total 1") {
		t.Fatalf("unexpected gateway metrics:\n%s", string(mBytes))
	}
}

func TestGatewayRateLimit429(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RateLimitPerMin = 1
	cfg.AgentBindings = map[string]AgentBinding{"tok1": {AgentID: "a1", OrgID: "o1"}}
	gw := New(cfg, nil, &mockSink{})
	defer gw.Shutdown(time.Second)
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	body := `{"events":[{"source_type":"syslog","event_type":"PING","summary":"rate check"}]}`
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ingest/batch", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok1")
		req.Header.Set("Content-Type", "application/json")
		resp, _ := http.DefaultClient.Do(req)
		resp.Body.Close()
		if i == 0 && resp.StatusCode != http.StatusAccepted {
			t.Fatalf("first req expected 202, got %d", resp.StatusCode)
		}
		if i == 1 && resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("second req expected 429, got %d", resp.StatusCode)
		}
	}
}
