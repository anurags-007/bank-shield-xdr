package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"time"
)

var (
	inlineBearerRe = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	inlineKvSecRe  = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|secret_id|api_key|private_key|client_secret|access_token|refresh_token|sas_token|session_key)([=:]\s*)([^\s,;]+)`)
	inlineCliSecRe = regexp.MustCompile(`(?i)(--?(?:password|passwd|secret|token|api[-_]key|client[-_]secret)\s+)([^\s,;]+)`)
)

const SchemaVersion = "2.0"

var sensitiveKeys = []string{
	"password", "passwd", "secret", "token", "authorization",
	"api_key", "apikey", "private_key", "mfa_secret", "totp",
	"pin", "cvv", "card_number", "aadhaar", "client_secret",
	"session_key", "sas_token", "cookie", "dsn",
}

// Event is the versioned OCSF/ECS telemetry envelope shared across Go, Rust, and Python.
type Event struct {
	SchemaVersion string         `json:"schema_version"`
	EventID       string         `json:"event_id"`
	CorrelationID string         `json:"correlation_id"`
	OrgID         string         `json:"org_id,omitempty"`
	AgentID       string         `json:"agent_id,omitempty"`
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
	e.OrgID = SanitizeText(e.OrgID, 64)
	e.AgentID = SanitizeText(e.AgentID, 64)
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
	if e.OrgID != "" {
		h.Write([]byte(e.OrgID))
		h.Write([]byte("|"))
	}
	h.Write([]byte(e.SourceType))
	h.Write([]byte("|"))
	h.Write([]byte(e.EventType))
	h.Write([]byte("|"))
	h.Write([]byte(e.TimestampUTC))
	h.Write([]byte("|"))
	h.Write([]byte(e.Summary))
	return "evt-" + hex.EncodeToString(h.Sum(nil))[:24]
}

// SanitizeText strips control characters, inline secrets, and caps length to prevent log injection.
func SanitizeText(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || (r >= 0 && r < 0x20) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	cleaned := inlineBearerRe.ReplaceAllString(b.String(), "$1 [REDACTED]")
	cleaned = inlineKvSecRe.ReplaceAllString(cleaned, "$1$2[REDACTED]")
	cleaned = inlineCliSecRe.ReplaceAllString(cleaned, "$1[REDACTED]")
	cleaned = strings.TrimSpace(cleaned)
	runes := []rune(cleaned)
	if len(runes) > maxLen {
		return string(runes[:maxLen])
	}
	return cleaned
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
