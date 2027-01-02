package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/config"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/ingest"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

func TestEnrollRotateAndForwarderTokenCallback(t *testing.T) {
	var enrollHits, rotateHits, batchHits int
	var lastAuthSeen string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		lastAuthSeen = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/api/v1/agents/enroll":
			enrollHits++
			var req map[string]any
			_ = json.Unmarshal(body, &req)
			if req["enrollment_token"] != "bsxenr_single_use_test" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"agent_id":"ag-test-01","agent_credential":"bsxag_cred_v1","credential_version":1}`))
		case "/api/v1/agents/credentials/rotate":
			rotateHits++
			if !strings.HasPrefix(lastAuthSeen, "Bearer bsxag_cred_v1") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"agent_id":"ag-test-01","agent_credential":"bsxag_cred_v2","credential_version":2}`))
		case "/api/v1/security-events/ingest/batch":
			batchHits++
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"accepted":1}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	credFile := filepath.Join(tmp, "agent.cred")

	cfg := config.Config{
		ForwardURL:          srv.URL + "/api/v1/security-events/ingest/batch",
		EnrollURL:           srv.URL + "/api/v1/agents/enroll",
		RotateURL:           srv.URL + "/api/v1/agents/credentials/rotate",
		AgentCredentialFile: credFile,
		AllowLoopbackURL:    true,
		ForwardTimeout:      3 * time.Second,
		MaxRetries:          2,
	}
	cli, err := NewClient(cfg, nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	reg := telemetry.AgentRegistration{
		AgentID:      "ag-test-01",
		Hostname:     "test-host",
		OSFamily:     "WINDOWS",
		OSVersion:    "11",
		Arch:         "amd64",
		AgentVersion: "2.1.0-go",
		IPAddress:    "127.0.0.1",
	}

	cred1, ver1, err := cli.Enroll(context.Background(), reg, "bsxenr_single_use_test")
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	if cred1 != "bsxag_cred_v1" || ver1 != 1 {
		t.Fatalf("unexpected enroll output: %s v%d", cred1, ver1)
	}
	if cli.CurrentToken() != "bsxag_cred_v1" {
		t.Fatalf("CurrentToken mismatch: %s", cli.CurrentToken())
	}
	rawSaved, err := os.ReadFile(credFile)
	if err != nil || strings.TrimSpace(string(rawSaved)) != "bsxag_cred_v1" {
		t.Fatalf("credential file not persisted properly: %v %q", err, string(rawSaved))
	}

	fwd := ingest.NewHTTPForwarderWithTokenFile(cfg.ForwardURL, "", "", cfg.ForwardTimeout, nil)
	fwd.SetTokenFunc(cli.CurrentToken)
	if err := fwd.ForwardBatch(context.Background(), []telemetry.Event{{EventID: "ev-1", EventType: "TEST_EV", Severity: "INFO", Summary: "enroll test 1"}}); err != nil {
		t.Fatalf("ForwardBatch failed: %v", err)
	}
	if lastAuthSeen != "Bearer bsxag_cred_v1" {
		t.Fatalf("expected forwarder to use enrolled credential v1, got %q", lastAuthSeen)
	}

	cred2, ver2, err := cli.RotateCredential(context.Background(), "ag-test-01")
	if err != nil || cred2 != "bsxag_cred_v2" || ver2 != 2 {
		t.Fatalf("RotateCredential failed: %v (%s v%d)", err, cred2, ver2)
	}
	if err := fwd.ForwardBatch(context.Background(), []telemetry.Event{{EventID: "ev-2", EventType: "TEST_EV_2", Severity: "INFO", Summary: "enroll test 2"}}); err != nil {
		t.Fatalf("ForwardBatch post-rotation failed: %v", err)
	}
	if lastAuthSeen != "Bearer bsxag_cred_v2" {
		t.Fatalf("expected forwarder to switch to rotated credential v2, got %q", lastAuthSeen)
	}
	if enrollHits != 1 || rotateHits != 1 || batchHits != 2 {
		t.Fatalf("unexpected hit counts enroll=%d rotate=%d batch=%d", enrollHits, rotateHits, batchHits)
	}
}

func TestNewClientRejectsMetadataSSRF(t *testing.T) {
	cfg := config.Config{
		EnrollURL:      "http://169.254.169.254/latest/meta-data/",
		ForwardTimeout: 2 * time.Second,
	}
	if _, err := NewClient(cfg, nil); err == nil {
		t.Fatal("expected SSRF metadata EnrollURL to be rejected")
	}
}
