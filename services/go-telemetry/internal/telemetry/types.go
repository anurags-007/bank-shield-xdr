package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

const SchemaVersion = "2.0"

var sensitiveKeys = []string{
	"password", "passwd", "secret", "token", "authorization",
	"api_key", "apikey", "private_key", "mfa_secret", "totp",
	"pin", "cvv", "card_number", "aadhaar",
}

// Event is the versioned telemetry envelope shared between Go, Rust, and Python.
type Event struct {
	SchemaVersion string         `json:"schema_version"`
	EventID       string         `json:"event_id"`
	CorrelationID string         `json:"correlation_id"`
	SourceType    string         `json:"source_type"`
	SourceName    string         `json:"source_name"`
	EventType     string         `json:"event_type"`
	Severity      string         `json:"severity"`
	TimestampUTC  string         `json:"timestamp_utc"`
	Summary       string         `json:"summary"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

// NormalizeAndRedact sanitizes control characters, stamps defaults, and redacts secrets.
func (e *Event) NormalizeAndRedact() {
	if e.SchemaVersion == "" {
		e.SchemaVersion = SchemaVersion
	}
	if e.TimestampUTC == "" {
		e.TimestampUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}
	e.Summary = SanitizeText(e.Summary, 255)
	e.SourceType = SanitizeText(e.SourceType, 48)
	e.SourceName = SanitizeText(e.SourceName, 80)
	e.EventType = SanitizeText(e.EventType, 80)
	e.Severity = strings.ToUpper(SanitizeText(e.Severity, 16))
	if e.Severity == "" {
		e.Severity = "INFO"
	}
	if e.Metadata != nil {
		e.Metadata = RedactMap(e.Metadata, 0)
	}
	if e.EventID == "" {
		e.EventID = e.ComputeDedupeID()
	}
}

// ComputeDedupeID computes a deterministic SHA-256 event identifier for deduplication.
func (e *Event) ComputeDedupeID() string {
	h := sha256.New()
	h.Write([]byte(e.SourceType))
	h.Write([]byte("|"))
	h.Write([]byte(e.EventType))
	h.Write([]byte("|"))
	h.Write([]byte(e.TimestampUTC))
	h.Write([]byte("|"))
	h.Write([]byte(e.Summary))
	return "evt-" + hex.EncodeToString(h.Sum(nil))[:24]
}

// SanitizeText strips control characters and caps length to prevent log injection.
func SanitizeText(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(s))
	count := 0
	for _, r := range s {
		if count >= maxLen {
			break
		}
		if r == '\r' || r == '\n' || (r >= 0 && r < 0x20) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		count++
	}
	return strings.TrimSpace(b.String())
}

// RedactMap recursively redacts sensitive keys up to depth 6.
func RedactMap(m map[string]any, depth int) map[string]any {
	if depth > 6 {
		return map[string]any{"_truncated": "[DEPTH_LIMIT]"}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		low := strings.ToLower(k)
		redacted := false
		for _, pat := range sensitiveKeys {
			if strings.Contains(low, pat) {
				redacted = true
				break
			}
		}
		if redacted {
			out[k] = "[REDACTED]"
			continue
		}
		switch tv := v.(type) {
		case map[string]any:
			out[k] = RedactMap(tv, depth+1)
		case string:
			out[k] = SanitizeText(tv, 1000)
		default:
			out[k] = v
		}
	}
	return out
}
