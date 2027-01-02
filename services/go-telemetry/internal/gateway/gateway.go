package gateway

import (
	"bytes"
	"container/list"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/broker"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/config"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/spool"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

// AgentBinding binds a credential or mTLS certificate identity to an organization and agent.
type AgentBinding struct {
	AgentID string
	OrgID   string
}

// DownstreamSink abstracts JetStream or HTTP FastAPI forwarding.
type DownstreamSink interface {
	SendBatch(ctx context.Context, orgID string, sourceName string, events []telemetry.Event) error
	Ready(ctx context.Context) (bool, string)
}

// BrokerSink delivers batches to NATS JetStream with PubAck confirmation.
type BrokerSink struct {
	Broker *broker.JetStreamBroker
}

func (s *BrokerSink) SendBatch(ctx context.Context, orgID string, _ string, events []telemetry.Event) error {
	_, err := s.Broker.Publish(ctx, orgID, events)
	return err
}

func (s *BrokerSink) Ready(ctx context.Context) (bool, string) {
	st := s.Broker.Status(ctx)
	return st.State == "LIVE", st.State
}

// HTTPSink forwards batches to FastAPI /api/v1/security-events/ingest/batch with SSRF/proxy protections.
type HTTPSink struct {
	ForwardURL   string
	ForwardToken string
	Client       *http.Client
}

func NewHTTPSink(forwardURL, token string, allowLoopback bool, timeout time.Duration, tlsCfg *tls.Config) (*HTTPSink, error) {
	if err := config.ValidateForwardURL(forwardURL, allowLoopback); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &HTTPSink{
		ForwardURL:   forwardURL,
		ForwardToken: token,
		Client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:           nil,
				TLSClientConfig: tlsCfg,
			},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (s *HTTPSink) SendBatch(ctx context.Context, orgID string, sourceName string, events []telemetry.Event) error {
	body, err := json.Marshal(map[string]any{
		"source_name":   sourceName,
		"events":        events,
		"run_detection": true,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.ForwardURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-BSX-Org-ID", orgID)
	if s.ForwardToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.ForwardToken)
	}
	resp, err := s.Client.Do(req) // #nosec G704 -- forwardURL validated via config.ValidateForwardURL & Proxy:nil
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("downstream HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *HTTPSink) Ready(_ context.Context) (bool, string) {
	return s.ForwardURL != "", "HTTP_DIRECT"
}

// Config controls bounded concurrency, schema limits, rate limits, and downstream retries.
type Config struct {
	ListenAddr       string
	MaxBodyBytes     int64
	MaxBatchEvents   int
	QueueCapacity    int
	WorkerCount      int
	RateLimitPerMin  int
	MaxRetries       int
	IdempotencyCap   int
	AgentBindings    map[string]AgentBinding
	AllowUnauthLocal bool
}

func DefaultConfig() Config {
	return Config{
		ListenAddr:      "127.0.0.1:8091",
		MaxBodyBytes:    2 << 20, // 2 MiB
		MaxBatchEvents:  1000,
		QueueCapacity:   4096,
		WorkerCount:     8,
		RateLimitPerMin: 1200,
		MaxRetries:      3,
		IdempotencyCap:  50_000,
		AgentBindings:   map[string]AgentBinding{},
	}
}

type queuedJob struct {
	orgID      string
	sourceName string
	events     []telemetry.Event
}

// BoundedIdempotencyCache prevents duplicate processing within bounded memory.
type BoundedIdempotencyCache struct {
	mu   sync.Mutex
	cap  int
	ll   *list.List
	seen map[string]*list.Element
}

func NewBoundedIdempotencyCache(capacity int) *BoundedIdempotencyCache {
	if capacity <= 0 {
		capacity = 10_000
	}
	return &BoundedIdempotencyCache{
		cap:  capacity,
		ll:   list.New(),
		seen: make(map[string]*list.Element, capacity),
	}
}

func (c *BoundedIdempotencyCache) AddIfNew(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.seen[key]; exists {
		return false
	}
	if c.ll.Len() >= c.cap {
		oldest := c.ll.Back()
		if oldest != nil {
			k := c.ll.Remove(oldest).(string)
			delete(c.seen, k)
		}
	}
	el := c.ll.PushFront(key)
	c.seen[key] = el
	return true
}

type agentRateWindow struct {
	window time.Time
	count  int
}

// Gateway is the distributed Go telemetry ingestion server with WAL backup, rate limiting, and metrics.
type Gateway struct {
	cfg     Config
	spool   *spool.DurableSpool
	sink    DownstreamSink
	idemp   *BoundedIdempotencyCache
	queue   chan queuedJob
	rateMu  sync.Mutex
	rates   map[string]*agentRateWindow
	wg      sync.WaitGroup
	stopCh  chan struct{}
	stopped atomic.Bool

	acceptedTotal     atomic.Uint64
	rejectedTotal     atomic.Uint64
	deduplicatedTotal atomic.Uint64
	spooledTotal      atomic.Uint64
	dlqTotal          atomic.Uint64
	downstreamErrs    atomic.Uint64
	latencyCount      atomic.Uint64
	latencySumMs      atomic.Uint64
	latUnder10ms      atomic.Uint64
	latUnder50ms      atomic.Uint64
	latUnder250ms     atomic.Uint64
}

func New(cfg Config, sp *spool.DurableSpool, sink DownstreamSink) *Gateway {
	if cfg.QueueCapacity <= 0 {
		cfg.QueueCapacity = 4096
	}
	if cfg.WorkerCount <= 0 {
		cfg.WorkerCount = 4
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 2 << 20
	}
	if cfg.MaxBatchEvents <= 0 {
		cfg.MaxBatchEvents = 1000
	}
	g := &Gateway{
		cfg:    cfg,
		spool:  sp,
		sink:   sink,
		idemp:  NewBoundedIdempotencyCache(cfg.IdempotencyCap),
		queue:  make(chan queuedJob, cfg.QueueCapacity),
		rates:  make(map[string]*agentRateWindow),
		stopCh: make(chan struct{}),
	}
	for i := 0; i < cfg.WorkerCount; i++ {
		g.wg.Add(1)
		go g.workerLoop()
	}
	return g
}

func (g *Gateway) workerLoop() {
	defer g.wg.Done()
	for {
		select {
		case <-g.stopCh:
			for {
				select {
				case job := <-g.queue:
					g.deliverOrSpool(job)
				default:
					return
				}
			}
		case job := <-g.queue:
			g.deliverOrSpool(job)
		}
	}
}

func (g *Gateway) deliverOrSpool(job queuedJob) {
	if g.sink == nil {
		g.spoolBatch(job, "no downstream sink configured")
		return
	}
	maxAttempts := g.cfg.MaxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := g.sink.SendBatch(ctx, job.orgID, job.sourceName, job.events)
		cancel()
		if err == nil {
			return
		}
		lastErr = err
		g.downstreamErrs.Add(1)
		if attempt < maxAttempts-1 {
			time.Sleep(broker.ExponentialBackoff(attempt))
		}
	}
	reason := "downstream error"
	if lastErr != nil {
		reason = lastErr.Error()
	}
	g.spoolBatch(job, reason)
}

func (g *Gateway) spoolBatch(job queuedJob, reason string) {
	if g.spool == nil {
		return
	}
	for _, ev := range job.events {
		if err := g.spool.AppendWAL(ev); err != nil {
			_ = g.spool.AppendDLQ(ev, reason+": "+err.Error())
			g.dlqTotal.Add(1)
		} else {
			g.spooledTotal.Add(1)
		}
	}
}

// FlushWAL attempts to replay buffered WAL events back to the recovered downstream sink.
func (g *Gateway) FlushWAL(ctx context.Context) (int, int, error) {
	if g.spool == nil || g.sink == nil {
		return 0, 0, nil
	}
	events, err := g.spool.ReplayWAL()
	if err != nil || len(events) == 0 {
		return 0, 0, err
	}
	if err := g.spool.ClearWAL(); err != nil {
		return 0, 0, err
	}
	replayed, reSpooled := 0, 0
	for i := 0; i < len(events); i += 100 {
		end := i + 100
		if end > len(events) {
			end = len(events)
		}
		chunk := events[i:end]
		org := chunk[0].OrgID
		if org == "" {
			org = "default-org"
		}
		if sErr := g.sink.SendBatch(ctx, org, "gateway-wal-replay", chunk); sErr != nil {
			for _, ev := range chunk {
				_ = g.spool.AppendWAL(ev)
				reSpooled++
			}
			return replayed, reSpooled, sErr
		}
		replayed += len(chunk)
	}
	return replayed, reSpooled, nil
}

// Shutdown drains queued items cleanly.
func (g *Gateway) Shutdown(timeout time.Duration) {
	if g.stopped.Swap(true) {
		return
	}
	close(g.stopCh)
	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		log.Println("[gateway] shutdown timeout waiting for workers")
	}
}

func (g *Gateway) allowRate(key string) bool {
	if g.cfg.RateLimitPerMin <= 0 {
		return true
	}
	nowMin := time.Now().UTC().Truncate(time.Minute)
	g.rateMu.Lock()
	defer g.rateMu.Unlock()
	if len(g.rates) > 4096 {
		g.rates = make(map[string]*agentRateWindow)
	}
	w, ok := g.rates[key]
	if !ok || !w.window.Equal(nowMin) {
		w = &agentRateWindow{window: nowMin, count: 0}
		g.rates[key] = w
	}
	if w.count >= g.cfg.RateLimitPerMin {
		return false
	}
	w.count++
	return true
}

func (g *Gateway) authenticate(r *http.Request) (AgentBinding, bool) {
	// 1. mTLS client certificate identity binding if present
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		cert := r.TLS.PeerCertificates[0]
		cn := strings.TrimSpace(cert.Subject.CommonName)
		org := "default-org"
		if len(cert.Subject.Organization) > 0 && strings.TrimSpace(cert.Subject.Organization[0]) != "" {
			org = strings.TrimSpace(cert.Subject.Organization[0])
		}
		if cn != "" {
			return AgentBinding{AgentID: cn, OrgID: org}, true
		}
	}
	// 2. Scoped Bearer agent credential check
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) {
		rawTok := strings.TrimSpace(auth[len(prefix):])
		for tok, binding := range g.cfg.AgentBindings {
			if subtle.ConstantTimeCompare([]byte(rawTok), []byte(tok)) == 1 {
				return binding, true
			}
		}
	}
	if g.cfg.AllowUnauthLocal {
		return AgentBinding{AgentID: "local-dev-agent", OrgID: "default-org"}, true
	}
	return AgentBinding{}, false
}

func validateEventSchema(ev *telemetry.Event) error {
	if strings.TrimSpace(ev.SourceType) == "" {
		return errors.New("missing required field: source_type")
	}
	if strings.TrimSpace(ev.EventType) == "" {
		return errors.New("missing required field: event_type")
	}
	if strings.TrimSpace(ev.Summary) == "" {
		return errors.New("missing required field: summary")
	}
	if ev.TimestampUTC != "" {
		if _, err := time.Parse(time.RFC3339Nano, ev.TimestampUTC); err != nil {
			if _, err2 := time.Parse(time.RFC3339, ev.TimestampUTC); err2 != nil {
				return fmt.Errorf("invalid RFC3339 timestamp_utc: %w", err)
			}
		}
	}
	return nil
}

// Handler returns the HTTP router exposing /v1/ingest/batch, /healthz, /readyz, and /metrics.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","service":"bsx-go-gateway","version":"2.2.0-go"}`))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		ready := true
		detail := "SPOOL_ONLY"
		if g.sink != nil {
			ready, detail = g.sink.Ready(r.Context())
		}
		code := http.StatusOK
		if !ready && g.spool == nil {
			code = http.StatusServiceUnavailable
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ready":         ready || g.spool != nil,
			"downstream":    detail,
			"queue_depth":   len(g.queue),
			"spooled_total": g.spooledTotal.Load(),
		})
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		var b strings.Builder
		fmt.Fprintf(&b, "# TYPE bsx_gateway_events_accepted_total counter\nbsx_gateway_events_accepted_total %d\n", g.acceptedTotal.Load())
		fmt.Fprintf(&b, "# TYPE bsx_gateway_events_rejected_total counter\nbsx_gateway_events_rejected_total %d\n", g.rejectedTotal.Load())
		fmt.Fprintf(&b, "# TYPE bsx_gateway_events_deduplicated_total counter\nbsx_gateway_events_deduplicated_total %d\n", g.deduplicatedTotal.Load())
		fmt.Fprintf(&b, "# TYPE bsx_gateway_events_spooled_total counter\nbsx_gateway_events_spooled_total %d\n", g.spooledTotal.Load())
		fmt.Fprintf(&b, "# TYPE bsx_gateway_events_dlq_total counter\nbsx_gateway_events_dlq_total %d\n", g.dlqTotal.Load())
		fmt.Fprintf(&b, "# TYPE bsx_gateway_downstream_errors_total counter\nbsx_gateway_downstream_errors_total %d\n", g.downstreamErrs.Load())
		fmt.Fprintf(&b, "# TYPE bsx_gateway_queue_depth gauge\nbsx_gateway_queue_depth %d\n", len(g.queue))
		fmt.Fprintf(&b, "# TYPE bsx_gateway_ingest_latency_ms_count counter\nbsx_gateway_ingest_latency_ms_count %d\n", g.latencyCount.Load())
		fmt.Fprintf(&b, "# TYPE bsx_gateway_ingest_latency_ms_sum counter\nbsx_gateway_ingest_latency_ms_sum %d\n", g.latencySumMs.Load())
		_, _ = w.Write([]byte(b.String()))
	})
	mux.HandleFunc("/v1/ingest/batch", g.handleIngestBatch)
	return mux
}

func (g *Gateway) handleIngestBatch(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	binding, ok := g.authenticate(r)
	if !ok {
		g.rejectedTotal.Add(1)
		http.Error(w, `{"error":"unauthorized agent credential"}`, http.StatusUnauthorized)
		return
	}
	if !g.allowRate(binding.OrgID + ":" + binding.AgentID) {
		g.rejectedTotal.Add(1)
		w.Header().Set("Retry-After", "60")
		http.Error(w, `{"error":"rate limit exceeded"}`, http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, g.cfg.MaxBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		g.rejectedTotal.Add(1)
		http.Error(w, `{"error":"payload too large or unreadable"}`, http.StatusRequestEntityTooLarge)
		return
	}
	var req struct {
		SourceName string            `json:"source_name"`
		Events     []telemetry.Event `json:"events"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		g.rejectedTotal.Add(1)
		http.Error(w, `{"error":"invalid JSON request"}`, http.StatusBadRequest)
		return
	}
	if len(req.Events) == 0 || len(req.Events) > g.cfg.MaxBatchEvents {
		g.rejectedTotal.Add(1)
		http.Error(w, `{"error":"batch size out of bounds (1..1000)"}`, http.StatusBadRequest)
		return
	}

	accepted := make([]telemetry.Event, 0, len(req.Events))
	deduped := 0
	for _, ev := range req.Events {
		// Strictly block agent_id or org_id spoofing against authenticated identity binding
		if ev.AgentID != "" && ev.AgentID != binding.AgentID {
			g.rejectedTotal.Add(1)
			http.Error(w, `{"error":"agent identity spoofing blocked"}`, http.StatusForbidden)
			return
		}
		if ev.OrgID != "" && ev.OrgID != binding.OrgID {
			g.rejectedTotal.Add(1)
			http.Error(w, `{"error":"cross-tenant org_id spoofing blocked"}`, http.StatusForbidden)
			return
		}
		if err := validateEventSchema(&ev); err != nil {
			g.rejectedTotal.Add(1)
			http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusUnprocessableEntity)
			return
		}
		ev.OrgID = binding.OrgID
		ev.AgentID = binding.AgentID
		ev.NormalizeAndRedact()
		if !g.idemp.AddIfNew(binding.OrgID + ":" + ev.EventID) {
			deduped++
			g.deduplicatedTotal.Add(1)
			continue
		}
		accepted = append(accepted, ev)
	}

	if len(accepted) > 0 {
		srcName := telemetry.SanitizeText(req.SourceName, 80)
		if srcName == "" {
			srcName = "go-gateway"
		}
		select {
		case g.queue <- queuedJob{orgID: binding.OrgID, sourceName: srcName, events: accepted}:
			g.acceptedTotal.Add(uint64(len(accepted)))
		default:
			// Queue saturated: try durable WAL fallback before returning 503 backpressure
			if g.spool != nil {
				for _, ev := range accepted {
					if err := g.spool.AppendWAL(ev); err != nil {
						g.rejectedTotal.Add(1)
						http.Error(w, `{"error":"queue and spool saturated"}`, http.StatusServiceUnavailable)
						return
					}
					g.spooledTotal.Add(1)
				}
			} else {
				g.rejectedTotal.Add(uint64(len(accepted)))
				http.Error(w, `{"error":"gateway queue saturated"}`, http.StatusServiceUnavailable)
				return
			}
		}
	}

	ms := uint64(time.Since(t0).Milliseconds())
	g.latencyCount.Add(1)
	g.latencySumMs.Add(ms)
	if ms <= 10 {
		g.latUnder10ms.Add(1)
	} else if ms <= 50 {
		g.latUnder50ms.Add(1)
	} else {
		g.latUnder250ms.Add(1)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":       "accepted",
		"org_id":       binding.OrgID,
		"accepted":     len(accepted),
		"deduplicated": deduped,
		"queue_depth":  len(g.queue),
	})
}
