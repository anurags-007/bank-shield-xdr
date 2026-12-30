package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/config"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/ingest"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/spool"
)

func main() {
	cfg := config.DefaultConfig()
	if v := os.Getenv("BSX_GO_LISTEN"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("BSX_GO_FORWARD_URL"); v != "" {
		cfg.ForwardURL = v
	}
	cfg.IngestToken = os.Getenv("BSX_GO_INGEST_TOKEN")
	cfg.ForwardToken = os.Getenv("BSX_GO_FORWARD_TOKEN")

	sp, err := spool.NewDurableSpool(cfg.SpoolDir)
	if err != nil {
		log.Fatalf("spool init failed: %v", err)
	}
	fwd := ingest.NewHTTPForwarder(cfg.ForwardURL, cfg.ForwardToken, cfg.ForwardTimeout)
	srv, err := ingest.NewServer(cfg, sp, fwd)
	if err != nil {
		log.Fatalf("config validation failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv.StartWorkers(ctx)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		ReadHeaderTimeout: 3 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	go func() {
		log.Printf("bsx-go-telemetry listening on %s", cfg.ListenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	srv.Shutdown()
}
