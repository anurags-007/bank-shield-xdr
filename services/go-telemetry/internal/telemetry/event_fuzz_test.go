package telemetry

import "testing"

func FuzzNormalizeAndRedact(f *testing.F) {
	f.Add(`{"event_type":"AUTH_LOGIN_FAILED","summary":"password=secret123 token=abc","severity":"HIGH"}`)
	f.Add("")
	f.Add("Bearer eyJhbGciOiJIUzI1NiJ9.test.sig")
	f.Fuzz(func(_ *testing.T, s string) {
		ev := Event{
			Summary:  s,
			Severity: s,
			Metadata: map[string]any{"raw": s, "password": s},
		}
		ev.NormalizeAndRedact()
	})
}
