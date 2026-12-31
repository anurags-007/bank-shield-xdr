package main

import (
	"context"
	"log/slog"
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
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/winlog"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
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
		logger.Error("spool init failed", "error", telemetry.SanitizeText(err.Error(), 200))
		os.Exit(1)
	}
	fwd := ingest.NewHTTPForwarder(cfg.ForwardURL, cfg.ForwardToken, cfg.ForwardTimeout)
	srv, err := ingest.NewServer(cfg, sp, fwd)
	if err != nil {
		logger.Error("config validation failed", "error", telemetry.SanitizeText(err.Error(), 200))
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if replayed, rErr := srv.ReplayPendingFromSpool(ctx); rErr != nil {
		logger.Warn("wal replay warning", "error", telemetry.SanitizeText(rErr.Error(), 200))
	} else if replayed > 0 {
		logger.Info("replayed buffered WAL events", "count", replayed)
	}
	srv.StartWorkers(ctx)

	if chEnv := strings.TrimSpace(os.Getenv("BSX_WINLOG_CHANNELS")); chEnv != "" {
		go runWinlogLoop(ctx, logger, srv, sp, strings.Split(chEnv, ","))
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
		logger.Info("bsx-go-telemetry listening", "addr", telemetry.SanitizeText(cfg.ListenAddr, 64))
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("http server error", "error", telemetry.SanitizeText(err.Error(), 200))
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	srv.Shutdown()
}

func runWinlogLoop(ctx context.Context, logger *slog.Logger, srv *ingest.Server, sp *spool.DurableSpool, channels []string) {
	checkpoints := sp.LoadWinlogCheckpoints()
	poll := func() {
		updated := false
		for _, ch := range channels {
			ch = strings.TrimSpace(ch)
			if ch == "" {
				continue
			}
			events, maxID, err := winlog.ReadChannelEvents(ctx, ch, checkpoints[ch], 25)
			if err != nil {
				logger.Warn("winlog poll error", "channel", telemetry.SanitizeText(ch, 80), "error", telemetry.SanitizeText(err.Error(), 200))
				continue
			}
			enqueuedAll := true
			for _, ev := range events {
				if _, err := srv.Enqueue(ev); err != nil {
					logger.Warn("winlog enqueue error", "error", telemetry.SanitizeText(err.Error(), 200))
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
			if err := sp.SaveWinlogCheckpoints(checkpoints); err != nil {
				logger.Warn("winlog checkpoint save failed", "error", telemetry.SanitizeText(err.Error(), 200))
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
