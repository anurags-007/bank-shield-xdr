package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/config"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

func TestAgentClientRegistrationHeartbeatInventoryAndSSRF(t *testing.T) {
	badCfg := config.DefaultConfig()
	badCfg.IngestToken = "test-ingest-token-at-least-16-chars"
	badCfg.HeartbeatURL = "http://169.254.169.254/latest"
	if _, err := NewClient(badCfg, nil); err == nil {
		t.Fatal("expected SSRF rejection on metadata heartbeat URL")
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fwd-token-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.IngestToken = "test-ingest-token-at-least-16-chars"
	cfg.ForwardToken = "fwd-token-secret"
	cfg.RegisterURL = srv.URL + "/api/v1/agents/register"
	cfg.HeartbeatURL = srv.URL + "/api/v1/agents/heartbeat"
	cfg.InventoryURL = srv.URL + "/api/v1/agents/inventory"

	cli, err := NewClient(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Register(context.Background(), telemetry.AgentRegistration{AgentID: "a-1", Hostname: "h-1"}); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendHeartbeat(context.Background(), telemetry.AgentHeartbeat{AgentID: "a-1", Status: "ONLINE"}); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendInventory(context.Background(), telemetry.HostInventorySnapshot{AgentID: "a-1", Hostname: "h-1"}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 authenticated agent calls, got %d", calls.Load())
	}
}
