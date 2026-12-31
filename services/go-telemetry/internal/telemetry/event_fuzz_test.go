package telemetry

import (
	"strings"
	"testing"
)

func FuzzNormalizeAndRedact(f *testing.F) {
	f.Add(`{"event_type":"AUTH_LOGIN_FAILED","summary":"password=secret123 token=abc","severity":"HIGH"}`)
	f.Add("")
	f.Add("Bearer eyJhbGciOiJIUzI1NiJ9.test.sig")
	f.Fuzz(func(t *testing.T, s string) {
		ev := Event{
			Summary:  s,
			Severity: s,
			Metadata: map[string]any{"raw": s, "password": s},
		}
		ev.NormalizeAndRedact()
		if ev.Metadata["password"] != "[REDACTED]" {
			t.Fatalf("password key was not redacted")
		}
		if strings.ContainsAny(ev.Summary, "\r\n\x00") {
			t.Fatalf("control chars remained in summary")
		}
	})
}
