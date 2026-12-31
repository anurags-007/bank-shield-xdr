package spool

import (
	"testing"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

func TestDurableSpoolWALReplayAndDLQ(t *testing.T) {
	dir := t.TempDir()
	sp, err := NewDurableSpool(dir)
	if err != nil {
		t.Fatalf("NewDurableSpool: %v", err)
	}
	ev := telemetry.Event{
		SourceType: "auth_log",
		EventType:  "LOGIN_FAIL",
		Summary:    "failed login\nforged_line",
		Metadata:   map[string]any{"mfa_secret": "PLAIN_SECRET", "ip": "10.0.0.1"},
	}
	ev.NormalizeAndRedact()
	if ev.Metadata["mfa_secret"] != "[REDACTED]" {
		t.Fatalf("expected secret redacted, got %v", ev.Metadata["mfa_secret"])
	}
	if err := sp.AppendWAL(ev); err != nil {
		t.Fatalf("AppendWAL: %v", err)
	}
	replayed, err := sp.ReplayWAL()
	if err != nil || len(replayed) != 1 || replayed[0].EventID != ev.EventID {
		t.Fatalf("ReplayWAL mismatch: %v, len=%d", err, len(replayed))
	}
	if err := sp.AppendDLQ(ev, "backend 503"); err != nil {
		t.Fatalf("AppendDLQ: %v", err)
	}
	if err := sp.SaveCheckpoint(ev.EventID, 1); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
}
