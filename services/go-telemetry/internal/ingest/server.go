package ingest

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/config"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/spool"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

// Forwarder sends normalized events to the FastAPI control plane.
type Forwarder interface {
	Forward(ctx context.Context, ev telemetry.Event) error
}

// BatchForwarder optionally sends multiple queued events in a single HTTP request.
type BatchForwarder interface {
	Forwarder
	ForwardBatch(ctx context.Context, evs []telemetry.Event) error
}

// HTTPForwarder implements Forwarder and BatchForwarder over bounded-timeout HTTP/HTTPS.
type HTTPForwarder struct {
	client    *http.Client
	url       string
	token     string
	tokenFile string
	tokenFunc func() string
}

func (f *HTTPForwarder) SetTokenFunc(fn func() string) {
	f.tokenFunc = fn
}

func NewHTTPForwarder(url, token string, timeout time.Duration) *HTTPForwarder {
	return NewHTTPForwarderWithTokenFile(url, token, "", timeout, nil)
}

func NewHTTPForwarderWithTLS(url, token string, timeout time.Duration, tlsCfg *tls.Config) *HTTPForwarder {
	return NewHTTPForwarderWithTokenFile(url, token, "", timeout, tlsCfg)
}

func NewHTTPForwarderWithTokenFile(url, token, tokenFile string, timeout time.Duration, tlsCfg *tls.Config) *HTTPForwarder {
	tr := &http.Transport{
		Proxy: nil, // block HTTP_PROXY/HTTPS_PROXY hijack
	}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	}
	return &HTTPForwarder{
		client: &http.Client{
			Timeout:   timeout,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse // prevent SSRF via redirect
			},
		},
		url:       url,
		token:     token,
		tokenFile: tokenFile,
	}
}

func (f *HTTPForwarder) Forward(ctx context.Context, ev telemetry.Event) error {
	return f.ForwardBatch(ctx, []telemetry.Event{ev})
}

func (f *HTTPForwarder) ForwardBatch(ctx context.Context, evs []telemetry.Event) error {
	if len(evs) == 0 {
		return nil
	}
	payload := map[string]any{
		"source_name":   "go-telemetry-collector",
		"events":        evs,
		"run_detection": true,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	tok := ""
	if f.tokenFunc != nil {
		tok = strings.TrimSpace(f.tokenFunc())
	}
	if tok == "" {
		tok = config.ResolveBearerToken(f.token, f.tokenFile)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("backend returned HTTP %d", resp.StatusCode)
}

// Server provides bounded, authenticated telemetry ingestion with durable spooling.
type Server struct {
	cfg       config.Config
	spool     *spool.DurableSpool
	forwarder Forwarder
	queueMu   sync.RWMutex
	closed    bool
	queue     chan telemetry.Event
	dedupeMu  sync.Mutex
	seen      map[string]time.Time
	rateMu    sync.Mutex
	rates     map[string]*rateBucket
	wg        sync.WaitGroup

	accepted   atomic.Uint64
	deduped    atomic.Uint64
	rejected   atomic.Uint64
	forwarded  atomic.Uint64
	dlqCount   atomic.Uint64
	startedAt  time.Time
	channelsMu sync.RWMutex
	channels   []telemetry.ChannelStatus
}

type rateBucket struct {
	count   int
	resetAt time.Time
}

func NewServer(cfg config.Config, sp *spool.DurableSpool, fwd Forwarder) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Server{
		cfg:       cfg,
		spool:     sp,
		forwarder: fwd,
		queue:     make(chan telemetry.Event, cfg.QueueCapacity),
		seen:      make(map[string]time.Time),
		rates:     make(map[string]*rateBucket),
		startedAt: time.Now().UTC(),
	}, nil
}

// SetChannels updates the live probed source capabilities reported in healthz and heartbeats.
func (s *Server) SetChannels(chs []telemetry.ChannelStatus) {
	s.channelsMu.Lock()
	defer s.channelsMu.Unlock()
	cp := make([]telemetry.ChannelStatus, len(chs))
	copy(cp, chs)
	s.channels = cp
}

// SnapshotStats returns bounded collector counters safely for heartbeats and health probes.
func (s *Server) SnapshotStats() (uptimeSec int64, qDepth int, fwd, dlq, rej, ded uint64, chs []telemetry.ChannelStatus) {
	s.channelsMu.RLock()
	chs = make([]telemetry.ChannelStatus, len(s.channels))
	copy(chs, s.channels)
	s.channelsMu.RUnlock()
	return int64(time.Since(s.startedAt).Seconds()), len(s.queue), s.forwarded.Load(), s.dlqCount.Load(), s.rejected.Load(), s.deduped.Load(), chs
}

// StartWorkers launches the bounded worker pool.
func (s *Server) StartWorkers(ctx context.Context) {
	for i := 0; i < s.cfg.WorkerCount; i++ {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			for {
				select {
				case <-ctx.Done():
					// Drain remaining buffered queue items to WAL cleanly before exit
					for {
						select {
						case ev, ok := <-s.queue:
							if !ok {
								return
							}
							_ = s.spool.AppendWAL(ev)
						default:
							return
						}
					}
				case ev, ok := <-s.queue:
					if !ok {
						return
					}
					if _, isBatch := s.forwarder.(BatchForwarder); isBatch {
						batch := make([]telemetry.Event, 1, 25)
						batch[0] = ev
					drainLoop:
						for len(batch) < 25 {
							select {
							case nextEv, more := <-s.queue:
								if !more {
									s.processBatch(ctx, batch)
									return
								}
								batch = append(batch, nextEv)
							default:
								break drainLoop
							}
						}
						s.processBatch(ctx, batch)
					} else {
						s.processEvent(ctx, ev)
					}
				}
			}
		}()
	}
}

// Shutdown drains remaining queued events to the durable spool safely without close races.
func (s *Server) Shutdown() {
	s.queueMu.Lock()
	if !s.closed {
		s.closed = true
		close(s.queue)
	}
	s.queueMu.Unlock()
	s.wg.Wait()
}

// ReplayPendingFromSpool recovers buffered WAL events on collector restart before clearing WAL.
func (s *Server) ReplayPendingFromSpool(ctx context.Context) (int, error) {
	events, err := s.spool.ReplayWAL()
	if err != nil || len(events) == 0 {
		return 0, err
	}
	if err := s.spool.ClearWAL(); err != nil {
		return 0, err
	}
	replayed := 0
	for _, ev := range events {
		if ctx.Err() != nil {
			_ = s.spool.AppendWAL(ev)
			continue
		}
		ev.NormalizeAndRedact()
		if s.isDuplicate(ev.EventID) {
			s.deduped.Add(1)
			continue
		}
		if err := s.spool.AppendWAL(ev); err != nil {
			return replayed, err
		}
		s.queueMu.RLock()
		if s.closed {
			s.queueMu.RUnlock()
			return replayed, errors.New("server shutting down")
		}
		select {
		case s.queue <- ev:
			s.accepted.Add(1)
			replayed++
		default:
			// Keep in WAL (already appended above) if queue full
		}
		s.queueMu.RUnlock()
	}
	return replayed, nil
}

func (s *Server) processBatch(ctx context.Context, batch []telemetry.Event) {
	bf, ok := s.forwarder.(BatchForwarder)
	if !ok {
		for _, ev := range batch {
			s.processEvent(ctx, ev)
		}
		return
	}
	var lastErr error
	for attempt := 0; attempt < s.cfg.MaxRetries; attempt++ {
		if ctx.Err() != nil {
			for _, ev := range batch {
				_ = s.spool.AppendWAL(ev)
			}
			return
		}
		if err := bf.ForwardBatch(ctx, batch); err == nil {
			cnt := s.forwarded.Add(uint64(len(batch)))
			_ = s.spool.SaveCheckpoint(batch[len(batch)-1].EventID, cnt)
			return
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			for _, ev := range batch {
				_ = s.spool.AppendWAL(ev)
			}
			return
		case <-time.After(time.Duration(25*(attempt+1)) * time.Millisecond):
		}
	}
	errMsg := "max batch retries exceeded"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	for _, ev := range batch {
		s.dlqCount.Add(1)
		_ = s.spool.AppendDLQ(ev, errMsg)
	}
}

func (s *Server) processEvent(ctx context.Context, ev telemetry.Event) {
	if s.forwarder == nil {
		s.forwarded.Add(1)
		return
	}
	var lastErr error
	for attempt := 0; attempt < s.cfg.MaxRetries; attempt++ {
		if ctx.Err() != nil {
			_ = s.spool.AppendWAL(ev)
			return
		}
		if err := s.forwarder.Forward(ctx, ev); err == nil {
			cnt := s.forwarded.Add(1)
			_ = s.spool.SaveCheckpoint(ev.EventID, cnt)
			return
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			_ = s.spool.AppendWAL(ev)
			return
		case <-time.After(time.Duration(25*(attempt+1)) * time.Millisecond):
		}
	}
	s.dlqCount.Add(1)
	errMsg := "max retries exceeded"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	_ = s.spool.AppendDLQ(ev, errMsg)
}

func (s *Server) isAuthorized(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return false
	}
	tok := strings.TrimPrefix(auth, prefix)
	return subtle.ConstantTimeCompare([]byte(tok), []byte(s.cfg.IngestToken)) == 1
}

func (s *Server) allowRate(remoteAddr string) bool {
	clientIP := remoteAddr
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && host != "" {
		clientIP = host
	}
	now := time.Now()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if len(s.rates) > 10_000 {
		for k, bucket := range s.rates {
			if now.After(bucket.resetAt) {
				delete(s.rates, k)
			}
		}
	}
	b, ok := s.rates[clientIP]
	if !ok || now.After(b.resetAt) {
		s.rates[clientIP] = &rateBucket{count: 1, resetAt: now.Add(time.Minute)}
		return true
	}
	if b.count >= s.cfg.RateLimitPerMin {
		return false
	}
	b.count++
	return true
}

func (s *Server) isDuplicate(eventID string) bool {
	now := time.Now()
	s.dedupeMu.Lock()
	defer s.dedupeMu.Unlock()
	if len(s.seen) > 50_000 {
		for k, exp := range s.seen {
			if now.After(exp) {
				delete(s.seen, k)
			}
		}
	}
	if exp, ok := s.seen[eventID]; ok && now.Before(exp) {
		return true
	}
	s.seen[eventID] = now.Add(5 * time.Minute)
	return false
}

// Handler returns the hardened HTTP mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		uptime, qd, fwd, dlq, _, _, chs := s.SnapshotStats()
		payload := map[string]any{
			"status":         "ok",
			"agent_id":       s.cfg.AgentID,
			"queue_depth":    qd,
			"forwarded":      fwd,
			"dlq_count":      dlq,
			"uptime_seconds": uptime,
			"channels":       chs,
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = fmt.Fprintf(
			w,
			"bsx_go_accepted_total %d\nbsx_go_deduped_total %d\nbsx_go_rejected_total %d\nbsx_go_forwarded_total %d\nbsx_go_dlq_total %d\nbsx_go_queue_depth %d\n",
			s.accepted.Load(), s.deduped.Load(), s.rejected.Load(), s.forwarded.Load(), s.dlqCount.Load(), len(s.queue),
		)
	})
	mux.HandleFunc("POST /ingest", s.handleIngest)
	return mux
}

// Enqueue validates, deduplicates, spools, and queues an internal collector event (e.g. winlog).
func (s *Server) Enqueue(ev telemetry.Event) (string, error) {
	ev.NormalizeAndRedact()
	if s.isDuplicate(ev.EventID) {
		s.deduped.Add(1)
		return "deduplicated", nil
	}
	if err := s.spool.AppendWAL(ev); err != nil {
		s.rejected.Add(1)
		return "error", err
	}
	s.queueMu.RLock()
	defer s.queueMu.RUnlock()
	if s.closed {
		s.rejected.Add(1)
		return "closing", errors.New("collector shutting down")
	}
	select {
	case s.queue <- ev:
		s.accepted.Add(1)
		return "accepted", nil
	default:
		s.rejected.Add(1)
		return "saturated", errors.New("queue saturated")
	}
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthorized(r) {
		s.rejected.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !s.allowRate(r.RemoteAddr) {
		s.rejected.Add(1)
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
	defer r.Body.Close()

	var ev telemetry.Event
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&ev); err != nil {
		s.rejected.Add(1)
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	ev.NormalizeAndRedact()
	if s.isDuplicate(ev.EventID) {
		s.deduped.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"status":"deduplicated","event_id":%q}`, ev.EventID)
		return
	}
	if err := s.spool.AppendWAL(ev); err != nil {
		s.rejected.Add(1)
		http.Error(w, "spool error", http.StatusInternalServerError)
		return
	}
	s.queueMu.RLock()
	if s.closed {
		s.queueMu.RUnlock()
		s.rejected.Add(1)
		http.Error(w, "collector shutting down", http.StatusServiceUnavailable)
		return
	}
	select {
	case s.queue <- ev:
		s.queueMu.RUnlock()
		s.accepted.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"status":"accepted","event_id":%q}`, ev.EventID)
	default:
		s.queueMu.RUnlock()
		s.rejected.Add(1)
		http.Error(w, "queue saturated (backpressure)", http.StatusServiceUnavailable)
	}
}
