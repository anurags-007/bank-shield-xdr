package broker

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

const (
	DefaultStreamName = "BSX_EVENTS"
	DefaultDLQStream  = "BSX_DLQ"
)

var safeTokenRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// JetStreamConfig configures durable at-least-once streaming on NATS JetStream.
type JetStreamConfig struct {
	URL           string
	Token         string
	Username      string
	Password      string
	StreamName    string
	DLQStreamName string
	RetentionAge  time.Duration
	MaxBytes      int64
	MaxMsgs       int64
	DupWindow     time.Duration
	MaxDeliver    int
	AckWait       time.Duration
	MaxAckPending int
	MaxRetries    int
	TLSConfig     *tls.Config
}

// DefaultJetStreamConfig returns bounded, durable defaults.
func DefaultJetStreamConfig(rawURL string) JetStreamConfig {
	return JetStreamConfig{
		URL:           rawURL,
		StreamName:    DefaultStreamName,
		DLQStreamName: DefaultDLQStream,
		RetentionAge:  24 * time.Hour,
		MaxBytes:      1 << 30, // 1 GiB default bound
		MaxMsgs:       2_000_000,
		DupWindow:     10 * time.Minute,
		MaxDeliver:    5,
		AckWait:       15 * time.Second,
		MaxAckPending: 1024,
		MaxRetries:    3,
	}
}

// BrokerStatus summarizes live JetStream connectivity, stream backlog, and DLQ utilization.
type BrokerStatus struct {
	Backend       string `json:"backend"`
	State         string `json:"state"` // NOT_CONFIGURED | OFFLINE | DEGRADED | LIVE
	ConnectedURL  string `json:"connected_url,omitempty"`
	StreamName    string `json:"stream_name"`
	StreamMsgs    uint64 `json:"stream_msgs"`
	StreamBytes   uint64 `json:"stream_bytes"`
	ConsumerCount int    `json:"consumer_count"`
	DLQMsgs       uint64 `json:"dlq_msgs"`
	LastError     string `json:"last_error,omitempty"`
}

// PublishResult captures publisher outcome cleanly.
type PublishResult struct {
	Accepted  int
	Duplicate int
	Failed    int
}

// SanitizeSubjectSegment normalizes org_id / source_type to block NATS wildcard (`*`, `>`) injection.
func SanitizeSubjectSegment(raw, fallback string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		cleaned = fallback
	}
	cleaned = strings.ReplaceAll(cleaned, ".", "_")
	cleaned = strings.ReplaceAll(cleaned, "*", "_")
	cleaned = strings.ReplaceAll(cleaned, ">", "_")
	if !safeTokenRe.MatchString(cleaned) {
		return "", errors.New("invalid NATS subject token (allowed: [a-zA-Z0-9_-]{1,64})")
	}
	return cleaned, nil
}

// BuildEventSubject builds a tenant-scoped subject `bsx.events.<org_id>.<source_type>`.
func BuildEventSubject(orgID, sourceType string) (string, error) {
	orgSeg, err := SanitizeSubjectSegment(orgID, "default-org")
	if err != nil {
		return "", fmt.Errorf("org_id: %w", err)
	}
	srcSeg, err := SanitizeSubjectSegment(sourceType, "generic_json")
	if err != nil {
		return "", fmt.Errorf("source_type: %w", err)
	}
	return "bsx.events." + orgSeg + "." + srcSeg, nil
}

// BuildDLQSubject builds a tenant-scoped dead-letter subject `bsx.dlq.<org_id>`.
func BuildDLQSubject(orgID string) (string, error) {
	orgSeg, err := SanitizeSubjectSegment(orgID, "default-org")
	if err != nil {
		return "", fmt.Errorf("org_id: %w", err)
	}
	return "bsx.dlq." + orgSeg, nil
}

// ValidateNATSURL verifies allowed schemes (`nats://` or `tls://`) and host presence.
func ValidateNATSURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("empty NATS URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid NATS URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "nats" && scheme != "tls" {
		return fmt.Errorf("unsupported NATS scheme %q (allowed: nats, tls)", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("NATS URL missing host")
	}
	return nil
}

// ExponentialBackoff calculates bounded exponential backoff duration for attempt `attempt` (0-indexed).
func ExponentialBackoff(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 6 {
		attempt = 6
	}
	d := 50 * time.Millisecond * time.Duration(1<<uint(attempt))
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	return d
}

// JetStreamBroker wraps an authenticated NATS JetStream connection, stream setup, publish, consume, and DLQ.
type JetStreamBroker struct {
	mu  sync.RWMutex
	cfg JetStreamConfig
	nc  *nats.Conn
	js  jetstream.JetStream
}

// NewJetStreamBroker connects to NATS JetStream and idempotently initializes streams.
func NewJetStreamBroker(ctx context.Context, cfg JetStreamConfig) (*JetStreamBroker, error) {
	if err := ValidateNATSURL(cfg.URL); err != nil {
		return nil, err
	}
	if cfg.StreamName == "" {
		cfg.StreamName = DefaultStreamName
	}
	if cfg.DLQStreamName == "" {
		cfg.DLQStreamName = DefaultDLQStream
	}
	opts := []nats.Option{
		nats.Name("bankshield-gateway-jetstream"),
		nats.Timeout(4 * time.Second),
		nats.ReconnectWait(500 * time.Millisecond),
		nats.MaxReconnects(-1),
	}
	if cfg.Token != "" {
		opts = append(opts, nats.Token(cfg.Token))
	}
	if cfg.Username != "" {
		opts = append(opts, nats.UserInfo(cfg.Username, cfg.Password))
	}
	if cfg.TLSConfig != nil {
		opts = append(opts, nats.Secure(cfg.TLSConfig))
	}
	nc, err := nats.Connect(cfg.URL, opts...)
	if err != nil {
		return nil, fmt.Errorf("connect NATS: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("init JetStream: %w", err)
	}
	b := &JetStreamBroker{cfg: cfg, nc: nc, js: js}
	if err := b.EnsureStreams(ctx); err != nil {
		nc.Close()
		return nil, err
	}
	return b, nil
}

// EnsureStreams creates or updates persistent `BSX_EVENTS` and `BSX_DLQ` streams.
func (b *JetStreamBroker) EnsureStreams(ctx context.Context) error {
	_, err := b.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:        b.cfg.StreamName,
		Description: "BANK-SHIELD XDR at-least-once security event stream",
		Subjects:    []string{"bsx.events.*.*"},
		Storage:     jetstream.FileStorage,
		Retention:   jetstream.LimitsPolicy,
		MaxAge:      b.cfg.RetentionAge,
		MaxBytes:    b.cfg.MaxBytes,
		MaxMsgs:     b.cfg.MaxMsgs,
		Duplicates:  b.cfg.DupWindow,
	})
	if err != nil {
		return fmt.Errorf("ensure stream %s: %w", b.cfg.StreamName, err)
	}
	_, err = b.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:        b.cfg.DLQStreamName,
		Description: "BANK-SHIELD XDR dead-letter stream after bounded redelivery",
		Subjects:    []string{"bsx.dlq.*"},
		Storage:     jetstream.FileStorage,
		Retention:   jetstream.LimitsPolicy,
		MaxAge:      7 * 24 * time.Hour,
		MaxBytes:    512 << 20,
	})
	if err != nil {
		return fmt.Errorf("ensure DLQ stream %s: %w", b.cfg.DLQStreamName, err)
	}
	return nil
}

// Publish publishes normalized events with PubAck confirmation, dedup MsgID, and bounded backoff retries.
func (b *JetStreamBroker) Publish(ctx context.Context, orgID string, events []telemetry.Event) (PublishResult, error) {
	var res PublishResult
	if len(events) == 0 {
		return res, nil
	}
	maxAttempts := b.cfg.MaxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	for _, ev := range events {
		ev.OrgID = orgID
		ev.NormalizeAndRedact()
		subj, err := BuildEventSubject(orgID, ev.SourceType)
		if err != nil {
			res.Failed++
			return res, err
		}
		payload, err := json.Marshal(ev)
		if err != nil {
			res.Failed++
			return res, err
		}
		msgID := ev.EventID
		var pubErr error
		for attempt := 0; attempt < maxAttempts; attempt++ {
			ack, err := b.js.Publish(ctx, subj, payload, jetstream.WithMsgID(msgID))
			if err == nil {
				if ack.Duplicate {
					res.Duplicate++
				} else {
					res.Accepted++
				}
				pubErr = nil
				break
			}
			pubErr = err
			if attempt < maxAttempts-1 {
				select {
				case <-ctx.Done():
					return res, ctx.Err()
				case <-time.After(ExponentialBackoff(attempt)):
				}
			}
		}
		if pubErr != nil {
			res.Failed++
			return res, fmt.Errorf("jetstream publish failed after retries: %w", pubErr)
		}
	}
	return res, nil
}

// ConsumeBatch pulls up to `batchSize` messages from a durable Pull Consumer group and runs handler.
// If handler returns an error and delivery count >= MaxDeliver, the message is forwarded to BSX_DLQ and Term'd.
func (b *JetStreamBroker) ConsumeBatch(
	ctx context.Context,
	durableName string,
	orgFilter string,
	batchSize int,
	handler func(ev telemetry.Event) error,
) (int, int, error) {
	if batchSize <= 0 {
		batchSize = 50
	}
	filterSubject := "bsx.events.*.*"
	if strings.TrimSpace(orgFilter) != "" {
		orgSeg, err := SanitizeSubjectSegment(orgFilter, "default-org")
		if err != nil {
			return 0, 0, err
		}
		filterSubject = "bsx.events." + orgSeg + ".*"
	}
	cons, err := b.js.CreateOrUpdateConsumer(ctx, b.cfg.StreamName, jetstream.ConsumerConfig{
		Durable:       durableName,
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       b.cfg.AckWait,
		MaxDeliver:    b.cfg.MaxDeliver,
		MaxAckPending: b.cfg.MaxAckPending,
		FilterSubject: filterSubject,
		DeliverPolicy: jetstream.DeliverAllPolicy,
	})
	if err != nil {
		return 0, 0, fmt.Errorf("ensure consumer %s: %w", durableName, err)
	}
	msgs, err := cons.Fetch(batchSize, jetstream.FetchMaxWait(2*time.Second))
	if err != nil {
		return 0, 0, fmt.Errorf("fetch batch: %w", err)
	}
	acked, dlqd := 0, 0
	for msg := range msgs.Messages() {
		var ev telemetry.Event
		if uErr := json.Unmarshal(msg.Data(), &ev); uErr != nil {
			_ = b.publishDLQRaw(ctx, "default-org", msg.Data(), "invalid json payload")
			_ = msg.Term()
			dlqd++
			continue
		}
		if hErr := handler(ev); hErr != nil {
			meta, mErr := msg.Metadata()
			delivered := uint64(1)
			if mErr == nil && meta != nil {
				delivered = meta.NumDelivered
			}
			if int(delivered) >= b.cfg.MaxDeliver {
				_ = b.publishDLQRaw(ctx, ev.OrgID, msg.Data(), hErr.Error())
				_ = msg.Term()
				dlqd++
			} else {
				_ = msg.NakWithDelay(ExponentialBackoff(int(delivered)))
			}
			continue
		}
		if aErr := msg.Ack(); aErr == nil {
			acked++
		}
	}
	return acked, dlqd, msgs.Error()
}

func (b *JetStreamBroker) publishDLQRaw(ctx context.Context, orgID string, payload []byte, reason string) error {
	subj, err := BuildDLQSubject(orgID)
	if err != nil {
		subj = "bsx.dlq.default-org"
	}
	dlqEnvelope, _ := json.Marshal(map[string]any{
		"org_id":    orgID,
		"reason":    telemetry.SanitizeText(reason, 255),
		"raw_event": json.RawMessage(payload),
		"dlq_at":    time.Now().UTC().Format(time.RFC3339Nano),
	})
	_, err = b.js.Publish(ctx, subj, dlqEnvelope)
	return err
}

// Status reports live stream message depth, consumer count, and DLQ state.
func (b *JetStreamBroker) Status(ctx context.Context) BrokerStatus {
	b.mu.RLock()
	nc := b.nc
	js := b.js
	cfg := b.cfg
	b.mu.RUnlock()

	st := BrokerStatus{
		Backend:    "NATS_JETSTREAM",
		StreamName: cfg.StreamName,
	}
	if nc == nil || js == nil || !nc.IsConnected() {
		st.State = "OFFLINE"
		st.LastError = "NATS connection inactive"
		return st
	}
	st.ConnectedURL = nc.ConnectedUrl()
	st.State = "LIVE"
	if stream, err := js.Stream(ctx, cfg.StreamName); err == nil {
		if info, iErr := stream.Info(ctx); iErr == nil {
			st.StreamMsgs = info.State.Msgs
			st.StreamBytes = info.State.Bytes
			st.ConsumerCount = info.State.Consumers
		}
	} else {
		st.State = "DEGRADED"
		st.LastError = err.Error()
	}
	if dlq, err := js.Stream(ctx, cfg.DLQStreamName); err == nil {
		if info, iErr := dlq.Info(ctx); iErr == nil {
			st.DLQMsgs = info.State.Msgs
		}
	}
	return st
}

// Close closes the underlying NATS connection gracefully.
func (b *JetStreamBroker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.nc != nil {
		_ = b.nc.Drain()
		b.nc.Close()
		b.nc = nil
	}
}
