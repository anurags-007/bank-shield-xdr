package ingest

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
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
}
