package winlog

import (
	"context"
	"runtime"
	"testing"
)

func TestReadWindowsApplicationChannelAndRejectUnauthorized(t *testing.T) {
	if _, _, err := ReadChannelEvents(context.Background(), "ForbiddenChannel", 0, 5); err == nil {
		t.Fatal("expected unauthorized channel rejection")
	}
	// DTD / ENTITY injection rejection check (runs on all OSes)
	if _, _, xErr := ParseChannelXML("Application", []byte(`<!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><Event/>`), 0); xErr == nil {
		t.Fatal("expected XML DTD/ENTITY rejection")
	}
	if runtime.GOOS != "windows" {
		st := ProbeChannel(context.Background(), "Application")
		if st.Status != "UNSUPPORTED_OS" {
			t.Fatalf("expected UNSUPPORTED_OS on non-Windows, got %+v", st)
		}
		t.Skip("Windows Event Log test runs on Windows hosts")
	}
	events, maxID, err := ReadChannelEvents(context.Background(), "Application", 0, 5)
	if err != nil {
		t.Fatalf("ReadChannelEvents(Application) failed: %v", err)
	}
	if len(events) == 0 || maxID <= 0 {
		t.Fatalf("expected live Windows Application events, got len=%d maxID=%d", len(events), maxID)
	}
	if events[0].SourceType != "windows_event_log" {
		t.Fatalf("unexpected source_type: %s", events[0].SourceType)
	}

	// Verify Defender, PowerShell, Security, and Sysmon read-only probes never panic/alter policies
	probes := ProbeAllowedChannels(context.Background())
	if len(probes) != 6 {
		t.Fatalf("expected 6 probed Windows channels, got %d", len(probes))
	}
}
