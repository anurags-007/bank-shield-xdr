package broker

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

func TestSubjectSanitizationBlocksWildcards(t *testing.T) {
	subj, err := BuildEventSubject("org.alpha*", "suricata>eve")
	if err != nil {
		t.Fatalf("expected clean sanitization, got err=%v", err)
	}
	if strings.Contains(subj, "*") || strings.Contains(subj, ">") {
		t.Fatalf("wildcard leaked into subject: %q", subj)
	}
	if subj != "bsx.events.org_alpha_.suricata_eve" {
		t.Fatalf("unexpected sanitized subject: %s", subj)
	}

	if _, err := SanitizeSubjectSegment("bad space!", "fallback"); err == nil {
		t.Fatal("expected invalid subject token error for spaces/punctuation")
	}
}

func TestValidateNATSURL(t *testing.T) {
	if err := ValidateNATSURL("nats://127.0.0.1:4222"); err != nil {
		t.Fatalf("expected valid nats URL, got %v", err)
	}
	if err := ValidateNATSURL("tls://nats.internal:4222"); err != nil {
		t.Fatalf("expected valid tls URL, got %v", err)
	}
	if err := ValidateNATSURL("http://127.0.0.1:4222"); err == nil {
		t.Fatal("expected http scheme to be rejected for NATS URL")
	}
}

func TestExponentialBackoffBounded(t *testing.T) {
	prev := time.Duration(0)
	for i := 0; i <= 10; i++ {
		d := ExponentialBackoff(i)
		if d < 50*time.Millisecond || d > 2*time.Second {
			t.Fatalf("backoff %v out of bounds [50ms, 2s]", d)
		}
		if d < prev {
			t.Fatalf("backoff shrank at step %d: %v < %v", i, d, prev)
		}
		prev = d
	}
}

// TestLiveNATSJetStreamIntegration runs against an authorized live NATS JetStream broker when BSX_TEST_NATS_URL is set.
func TestLiveNATSJetStreamIntegration(t *testing.T) {
	natsURL := strings.TrimSpace(os.Getenv("BSX_TEST_NATS_URL"))
	if natsURL == "" {
		t.Skip("BSX_TEST_NATS_URL not set; live NATS JetStream integration skipped on Dockerless host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := DefaultJetStreamConfig(natsURL)
	cfg.MaxDeliver = 2
	cfg.AckWait = 2 * time.Second

	b, err := NewJetStreamBroker(ctx, cfg)
	if err != nil {
		t.Fatalf("NewJetStreamBroker failed: %v", err)
	}
	defer b.Close()

	ev := telemetry.Event{
		OrgID:        "org-ci-alpha",
		AgentID:      "ag-ci-1",
		SourceType:   "linux_auth",
		SourceName:   "sshd",
		EventType:    "SSH_FAILED_LOGIN",
		Severity:     "HIGH",
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Summary:      "CI JetStream test event",
	}
	res1, err := b.Publish(ctx, "org-ci-alpha", []telemetry.Event{ev})
	if err != nil || res1.Accepted != 1 {
		t.Fatalf("Publish 1 failed: res=%+v err=%v", res1, err)
	}
	// Idempotent duplicate publish with same deterministic EventID
	ev.NormalizeAndRedact()
	res2, err := b.Publish(ctx, "org-ci-alpha", []telemetry.Event{ev})
	if err != nil || res2.Duplicate != 1 {
		t.Fatalf("Expected duplicate detection on MsgID replay, got res=%+v err=%v", res2, err)
	}

	var received []string
	acked, dlqd, err := b.ConsumeBatch(ctx, "ci_group_ok", "org-ci-alpha", 10, func(e telemetry.Event) error {
		received = append(received, e.EventID)
		return nil
	})
	if err != nil || acked == 0 || dlqd != 0 || len(received) == 0 {
		t.Fatalf("ConsumeBatch failed: acked=%d dlqd=%d err=%v", acked, dlqd, err)
	}

	// Verify bounded redelivery -> BSX_DLQ on failing handler
	failEv := telemetry.Event{
		OrgID:        "org-ci-alpha",
		SourceType:   "suricata_eve",
		EventType:    "DLQ_TEST",
		Severity:     "CRITICAL",
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Summary:      "Trigger bounded redelivery into BSX_DLQ",
	}
	if _, err := b.Publish(ctx, "org-ci-alpha", []telemetry.Event{failEv}); err != nil {
		t.Fatalf("DLQ publish failed: %v", err)
	}
	// Deliver twice (`MaxDeliver=2`) to force DLQ routing
	for attempt := 0; attempt < 3; attempt++ {
		_, dlqCount, _ := b.ConsumeBatch(ctx, "ci_group_dlq", "org-ci-alpha", 10, func(_ telemetry.Event) error {
			return errors.New("simulated downstream failure")
		})
		if dlqCount > 0 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	st := b.Status(ctx)
	if st.State != "LIVE" || st.DLQMsgs == 0 {
		t.Fatalf("Expected LIVE broker status with DLQMsgs > 0, got %+v", st)
	}
}
