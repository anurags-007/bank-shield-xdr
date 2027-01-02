package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/broker"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/gateway"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/spool"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/tlscfg"
)

func envOr(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func envIntOr(k string, d int) int {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return d
}

func main() {
	cfg := gateway.DefaultConfig()
	cfg.ListenAddr = envOr("BSX_GATEWAY_LISTEN_ADDR", "127.0.0.1:8091")
	cfg.RateLimitPerMin = envIntOr("BSX_GATEWAY_RATE_LIMIT_PER_MIN", 1200)
	cfg.WorkerCount = envIntOr("BSX_GATEWAY_WORKERS", 8)
	cfg.QueueCapacity = envIntOr("BSX_GATEWAY_QUEUE_CAP", 4096)
	cfg.AllowUnauthLocal = strings.EqualFold(os.Getenv("BSX_GATEWAY_ALLOW_UNAUTH_LOCAL"), "true")

	if rawBindings := strings.TrimSpace(os.Getenv("BSX_GATEWAY_AGENT_BINDINGS_JSON")); rawBindings != "" {
		_ = json.Unmarshal([]byte(rawBindings), &cfg.AgentBindings)
	}
	if fileBindings := strings.TrimSpace(os.Getenv("BSX_GATEWAY_AGENT_BINDINGS_FILE")); fileBindings != "" {
		if b, err := os.ReadFile(filepath.Clean(fileBindings)); err == nil { // #nosec G304 -- operator-configured bindings path
			_ = json.Unmarshal(b, &cfg.AgentBindings)
		}
	}

	spoolDir := envOr("BSX_GATEWAY_SPOOL_DIR", "./data/go_gateway_spool")
	sp, err := spool.NewDurableSpool(spoolDir)
	if err != nil {
		log.Fatalf("init gateway spool: %v", err)
	}

	var serverTLS *tls.Config
	certFile := strings.TrimSpace(os.Getenv("BSX_TLS_CERT_FILE"))
	keyFile := strings.TrimSpace(os.Getenv("BSX_TLS_KEY_FILE"))
	caFile := strings.TrimSpace(os.Getenv("BSX_TLS_CLIENT_CA_FILE"))
	if certFile != "" && keyFile != "" {
		tcfg, tErr := tlscfg.LoadServerTLSConfig(certFile, keyFile, caFile)
		if tErr != nil {
			log.Fatalf("load server TLS/mTLS: %v", tErr)
		}
		serverTLS = tcfg
	}

	var clientTLS *tls.Config
	if bca := strings.TrimSpace(os.Getenv("BSX_BACKEND_CA_FILE")); bca != "" || certFile != "" {
		ct, cErr := tlscfg.LoadClientTLSConfig(bca, certFile, keyFile)
		if cErr != nil {
			log.Fatalf("load downstream TLS: %v", cErr)
		}
		clientTLS = ct
	}

	var sink gateway.DownstreamSink
	var jsBroker *broker.JetStreamBroker
	if natsURL := strings.TrimSpace(os.Getenv("BSX_NATS_URL")); natsURL != "" {
		jsCfg := broker.DefaultJetStreamConfig(natsURL)
		jsCfg.Token = strings.TrimSpace(os.Getenv("BSX_NATS_TOKEN"))
		jsCfg.Username = strings.TrimSpace(os.Getenv("BSX_NATS_USER"))
		jsCfg.Password = strings.TrimSpace(os.Getenv("BSX_NATS_PASSWORD"))
		jsCfg.TLSConfig = clientTLS
		b, bErr := broker.NewJetStreamBroker(context.Background(), jsCfg)
		if bErr != nil {
			log.Printf("[gateway] WARN: NATS JetStream unavailable at startup (%v); buffering to disk WAL until recovery", bErr)
		} else {
			jsBroker = b
			sink = &gateway.BrokerSink{Broker: b}
			defer jsBroker.Close()
		}
	} else if fwdURL := envOr("BSX_GATEWAY_FORWARD_URL", "http://127.0.0.1:8000/api/v1/security-events/ingest/batch"); fwdURL != "" {
		allowLoopback := !strings.EqualFold(os.Getenv("BSX_ALLOW_LOOPBACK"), "false")
		hs, hErr := gateway.NewHTTPSink(fwdURL, strings.TrimSpace(os.Getenv("BSX_FORWARD_TOKEN")), allowLoopback, 5*time.Second, clientTLS)
		if hErr != nil {
			log.Fatalf("configure downstream HTTP sink: %v", hErr)
		}
		sink = hs
	}

	gw := gateway.New(cfg, sp, sink)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Periodically flush buffered WAL events once downstream recovers
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _, _ = gw.FlushWAL(ctx)
			}
		}
	}()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           gw.Handler(),
		TLSConfig:         serverTLS,
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sCtx)
		gw.Shutdown(5 * time.Second)
	}()

	log.Printf("BANK-SHIELD Go Ingestion Gateway listening on %s (TLS=%v)", cfg.ListenAddr, serverTLS != nil)
	var serveErr error
	if serverTLS != nil {
		serveErr = srv.ListenAndServeTLS("", "")
	} else {
		serveErr = srv.ListenAndServe()
	}
	if serveErr != nil && serveErr != http.ErrServerClosed {
		log.Fatalf("gateway server failed: %v", serveErr)
	}
}
