package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/config"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/ingest"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/spool"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/winlog"
)

func main() {
	cfg := config.DefaultConfig()
	if v := os.Getenv("BSX_GO_LISTEN"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("BSX_GO_FORWARD_URL"); v != "" {
		cfg.ForwardURL = v
	}
	if v := os.Getenv("BSX_GO_SPOOL_DIR"); v != "" {
		cfg.SpoolDir = filepath.Clean(v)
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

	if chEnv := strings.TrimSpace(os.Getenv("BSX_WINLOG_CHANNELS")); chEnv != "" {
		go runWinlogLoop(ctx, srv, strings.Split(chEnv, ","), cfg.SpoolDir)
	}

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

func runWinlogLoop(ctx context.Context, srv *ingest.Server, channels []string, spoolDir string) {
	ckptPath := filepath.Join(filepath.Clean(spoolDir), "winlog_checkpoint.json")
	checkpoints := map[string]int64{}
	if raw, err := os.ReadFile(ckptPath); err == nil { // #nosec G304 G703 -- fixed filename inside validated spoolDir
		_ = json.Unmarshal(raw, &checkpoints)
	}
	poll := func() {
		updated := false
		for _, ch := range channels {
			ch = strings.TrimSpace(ch)
			if ch == "" {
				continue
			}
			events, maxID, err := winlog.ReadChannelEvents(ctx, ch, checkpoints[ch], 25)
			if err != nil {
				log.Printf("winlog poll error: %v", err)
				continue
			}
			enqueuedAll := true
			for _, ev := range events {
				if _, err := srv.Enqueue(ev); err != nil {
					log.Printf("winlog enqueue error: %v", err)
					enqueuedAll = false
					break
				}
			}
			if enqueuedAll && maxID != checkpoints[ch] {
				checkpoints[ch] = maxID
				updated = true
			}
		}
		if updated {
			if data, err := json.Marshal(checkpoints); err == nil {
				_ = os.WriteFile(ckptPath, data, 0o600) // #nosec G304 G703 -- fixed filename inside validated spoolDir
			}
		}
	}
	poll()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		}
	}
}
