package sysinv

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

func TestNetstatParserAndSnapshotSanitization(t *testing.T) {
	sample := `
  TCP    127.0.0.1:8000         0.0.0.0:0              LISTENING       1234
  TCP    192.168.1.5:55010      198.51.100.10:443      ESTABLISHED     5678
  UDP    0.0.0.0:5353           *:*                                    999
`
	sockets := ParseNetstatLines(sample, 10)
	if len(sockets) != 3 {
		t.Fatalf("expected 3 parsed sockets, got %d", len(sockets))
	}
	if sockets[1].RemoteAddr != "198.51.100.10" || sockets[1].RemotePort != 443 || sockets[1].PID != 5678 {
		t.Fatalf("unexpected TCP socket parse: %+v", sockets[1])
	}

	snap := telemetry.HostInventorySnapshot{
		AgentID: "agent-01",
		Processes: []telemetry.ProcessMeta{
			{PID: 100, Name: "python.exe", CommandLineRedacted: "python.exe --token super_secret_123 password=abc"},
		},
	}
	snap.Sanitize(10)
	if strings.Contains(snap.Processes[0].CommandLineRedacted, "abc") || strings.Contains(snap.Processes[0].CommandLineRedacted, "super_secret_123") {
		t.Fatalf("expected secret redaction in cmdline, got %q", snap.Processes[0].CommandLineRedacted)
	}

	liveSnap := CollectSnapshot(context.Background(), "agent-test-local", time.Now().Add(-time.Second), Options{
		CollectProcesses: true, CollectServices: true, CollectSoftware: true, CollectNetwork: true, CollectSecurityStatus: true, MaxItems: 15,
	})
	if liveSnap.Hostname == "" || liveSnap.Resources.CPUCount < 1 {
		t.Fatalf("expected valid host snapshot metrics, got %+v", liveSnap)
	}
}
