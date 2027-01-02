package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/agent"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/config"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/ingest"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/linuxlog"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/spool"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/sysinv"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/tlscfg"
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
	cfg.ForwardTokenFile = os.Getenv("BSX_GO_FORWARD_TOKEN_FILE")
	cfg.EnrollmentToken = os.Getenv("BSX_GO_ENROLLMENT_TOKEN")
	cfg.AgentCredentialFile = os.Getenv("BSX_GO_CREDENTIAL_FILE")
	cfg.TLSCertFile = os.Getenv("BSX_GO_TLS_CERT_FILE")
	cfg.TLSKeyFile = os.Getenv("BSX_GO_TLS_KEY_FILE")
	cfg.TLSClientCAFile = os.Getenv("BSX_GO_TLS_CLIENT_CA_FILE")
	cfg.BackendCAFile = os.Getenv("BSX_GO_BACKEND_CA_FILE")
	if v := os.Getenv("BSX_GO_QUEUE_CAPACITY"); v != "" {
		if qcap, err := strconv.Atoi(v); err == nil && qcap >= 16 && qcap <= 16384 {
			cfg.QueueCapacity = qcap
		}
	}
	if v := os.Getenv("BSX_GO_FORWARD_TIMEOUT_MS"); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms >= 100 && ms <= 60000 {
			cfg.ForwardTimeout = time.Duration(ms) * time.Millisecond
		}
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown-host"
	}
	cfg.AgentID = os.Getenv("BSX_GO_AGENT_ID")
	if cfg.AgentID == "" {
		cfg.AgentID = "bsx-go-" + strings.ToLower(hostname)
	}
	if os.Getenv("BSX_GO_ENABLE_AGENT") == "true" || cfg.EnrollmentToken != "" {
		cfg.EnableEndpointAgent = true
	}
	cfg.EnrollURL = os.Getenv("BSX_GO_ENROLL_URL")
	cfg.RotateURL = os.Getenv("BSX_GO_ROTATE_URL")
	cfg.RegisterURL = os.Getenv("BSX_GO_REGISTER_URL")
	cfg.HeartbeatURL = os.Getenv("BSX_GO_HEARTBEAT_URL")
	cfg.InventoryURL = os.Getenv("BSX_GO_INVENTORY_URL")
	if cfg.EnableEndpointAgent && strings.HasSuffix(cfg.ForwardURL, "/api/v1/security-events/ingest/batch") {
		base := strings.TrimSuffix(cfg.ForwardURL, "/api/v1/security-events/ingest/batch")
		if cfg.EnrollURL == "" {
			cfg.EnrollURL = base + "/api/v1/agents/enroll"
		}
		if cfg.RotateURL == "" {
			cfg.RotateURL = base + "/api/v1/agents/credentials/rotate"
		}
		if cfg.RegisterURL == "" {
			cfg.RegisterURL = base + "/api/v1/agents/register"
		}
		if cfg.HeartbeatURL == "" {
			cfg.HeartbeatURL = base + "/api/v1/agents/heartbeat"
		}
		if cfg.InventoryURL == "" {
			cfg.InventoryURL = base + "/api/v1/agents/inventory"
		}
	}
	if v := os.Getenv("BSX_GO_MAX_MEM_MB"); v != "" {
		if mb, err := strconv.ParseInt(v, 10, 64); err == nil && mb > 0 && mb <= 4096 {
			cfg.MaxMemoryMB = mb
		}
	}
	if cfg.MaxMemoryMB > 0 {
		debug.SetMemoryLimit(cfg.MaxMemoryMB << 20)
	}
	if v := os.Getenv("BSX_GO_HEARTBEAT_SEC"); v != "" {
		if sec, err := strconv.Atoi(v); err == nil && sec >= 5 && sec <= 3600 {
			cfg.HeartbeatInterval = time.Duration(sec) * time.Second
		}
	}
	if v := os.Getenv("BSX_GO_INVENTORY_SEC"); v != "" {
		if sec, err := strconv.Atoi(v); err == nil && sec >= 10 && sec <= 86400 {
			cfg.InventoryInterval = time.Duration(sec) * time.Second
		}
	}

	sp, err := spool.NewDurableSpool(cfg.SpoolDir)
	if err != nil {
		logger.Error("spool init failed", "error", telemetry.SanitizeText(err.Error(), 200))
		os.Exit(1)
	}

	var clientTLS *tls.Config
	if cfg.BackendCAFile != "" {
		clientTLS, err = tlscfg.LoadClientTLSConfig(cfg.BackendCAFile, "", "")
		if err != nil {
			logger.Error("client TLS config failed", "error", telemetry.SanitizeText(err.Error(), 200))
			os.Exit(1)
		}
	}
	var serverTLS *tls.Config
	if cfg.TLSCertFile != "" || cfg.TLSKeyFile != "" {
		serverTLS, err = tlscfg.LoadServerTLSConfig(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.TLSClientCAFile)
		if err != nil {
			logger.Error("server TLS config failed", "error", telemetry.SanitizeText(err.Error(), 200))
			os.Exit(1)
		}
	}

	fwd := ingest.NewHTTPForwarderWithTokenFile(cfg.ForwardURL, cfg.ForwardToken, cfg.ForwardTokenFile, cfg.ForwardTimeout, clientTLS)
	srv, err := ingest.NewServer(cfg, sp, fwd)
	if err != nil {
		logger.Error("config validation failed", "error", telemetry.SanitizeText(err.Error(), 200))
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Honest OS telemetry capability probe (never escalates privileges or alters audit policy)
	var capabilities []telemetry.ChannelStatus
	if runtime.GOOS == "windows" {
		capabilities = winlog.ProbeAllowedChannels(ctx)
	} else if runtime.GOOS == "linux" {
		capabilities = linuxlog.ProbeLinuxSources(ctx)
	}
	srv.SetChannels(capabilities)

	if replayed, rErr := srv.ReplayPendingFromSpool(ctx); rErr != nil {
		logger.Warn("wal replay warning", "error", telemetry.SanitizeText(rErr.Error(), 200))
	} else if replayed > 0 {
		logger.Info("replayed buffered WAL events", "count", replayed)
	}
	srv.StartWorkers(ctx)

	if chEnv := strings.TrimSpace(os.Getenv("BSX_WINLOG_CHANNELS")); chEnv != "" {
		go runWinlogLoop(ctx, logger, srv, sp, strings.Split(chEnv, ","), capabilities)
	}
	if lnxEnv := strings.TrimSpace(os.Getenv("BSX_LINUX_LOG_SOURCES")); lnxEnv != "" {
		go runLinuxLogLoop(ctx, logger, srv, hostname, strings.Split(lnxEnv, ","))
	}
	if cfg.EnableEndpointAgent || cfg.RegisterURL != "" || cfg.HeartbeatURL != "" || cfg.InventoryURL != "" {
		agClient, agErr := agent.NewClient(cfg, clientTLS)
		if agErr != nil {
			logger.Error("agent client init failed", "error", telemetry.SanitizeText(agErr.Error(), 200))
			os.Exit(1)
		}
		fwd.SetTokenFunc(agClient.CurrentToken)
		go runAgentLifecycleLoop(ctx, logger, cfg, srv, agClient, hostname, capabilities)
	}

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		TLSConfig:         serverTLS,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		ReadHeaderTimeout: 3 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	go func() {
		logger.Info("bsx-go-telemetry listening", "addr", telemetry.SanitizeText(cfg.ListenAddr, 64), "tls", serverTLS != nil)
		var lErr error
		if serverTLS != nil {
			lErr = httpSrv.ListenAndServeTLS("", "")
		} else {
			lErr = httpSrv.ListenAndServe()
		}
		if lErr != nil && lErr != http.ErrServerClosed {
			logger.Error("http server error", "error", telemetry.SanitizeText(lErr.Error(), 200))
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	srv.Shutdown()
}

func runAgentLifecycleLoop(
	ctx context.Context,
	logger *slog.Logger,
	cfg config.Config,
	srv *ingest.Server,
	agClient *agent.Client,
	hostname string,
	capabilities []telemetry.ChannelStatus,
) {
	invOpts := sysinv.Options{
		CollectProcesses:      cfg.CollectProcesses,
		CollectServices:       cfg.CollectServices,
		CollectSoftware:       cfg.CollectSoftware,
		CollectNetwork:        cfg.CollectNetwork,
		CollectSecurityStatus: cfg.CollectSecurityStatus,
		MaxItems:              cfg.MaxSnapshotItems,
	}
	started := time.Now().UTC()
	reg := telemetry.AgentRegistration{
		AgentID:        cfg.AgentID,
		Hostname:       telemetry.SanitizeText(hostname, 128),
		OSFamily:       strings.ToUpper(runtime.GOOS),
		OSVersion:      runtime.GOOS + "/" + runtime.GOARCH,
		Arch:           runtime.GOARCH,
		AgentVersion:   cfg.AgentVersion,
		IPAddress:      sysinv.ResolvePrimaryIP(),
		Capabilities:   capabilities,
		CollectModules: []string{"winlog", "linuxlog", "sysinv_readonly", "wal_spool"},
		StartedAtUTC:   started.Format(time.RFC3339Nano),
	}
	if cfg.EnrollmentToken != "" && agClient.CurrentToken() == "" {
		if _, credVer, err := agClient.Enroll(ctx, reg, cfg.EnrollmentToken); err != nil {
			logger.Warn("agent enrollment failed", "error", telemetry.SanitizeText(err.Error(), 180))
		} else {
			logger.Info("agent enrolled cleanly", "agent_id", telemetry.SanitizeText(cfg.AgentID, 80), "cred_version", credVer)
		}
	} else if err := agClient.Register(ctx, reg); err != nil {
		logger.Warn("agent registration failed", "error", telemetry.SanitizeText(err.Error(), 180))
	}

	sendHB := func() {
		uptime, qd, fwd, dlq, _, _, chs := srv.SnapshotStats()
		res := sysinv.RuntimeBaseMetrics(started)
		hb := telemetry.AgentHeartbeat{
			AgentID:        cfg.AgentID,
			Hostname:       telemetry.SanitizeText(hostname, 128),
			OSFamily:       strings.ToUpper(runtime.GOOS),
			Status:         "ONLINE",
			UptimeSeconds:  uptime,
			QueueDepth:     qd,
			ForwardedTotal: fwd,
			DLQTotal:       dlq,
			Goroutines:     res.GoRoutines,
			HeapAllocBytes: res.HeapAllocBytes,
			Channels:       chs,
			TimestampUTC:   time.Now().UTC().Format(time.RFC3339Nano),
		}
		if err := agClient.SendHeartbeat(ctx, hb); err != nil {
			logger.Warn("agent heartbeat failed", "error", telemetry.SanitizeText(err.Error(), 180))
		}
	}
	sendInv := func() {
		snap := sysinv.CollectSnapshot(ctx, cfg.AgentID, started, invOpts)
		snap.Channels = capabilities
		if err := agClient.SendInventory(ctx, snap); err != nil {
			logger.Warn("agent inventory upload failed", "error", telemetry.SanitizeText(err.Error(), 180))
		}
	}

	sendHB()
	sendInv()
	hbTicker := time.NewTicker(cfg.HeartbeatInterval)
	invTicker := time.NewTicker(cfg.InventoryInterval)
	defer hbTicker.Stop()
	defer invTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-hbTicker.C:
			sendHB()
		case <-invTicker.C:
			sendInv()
		}
	}
}

func runWinlogLoop(
	ctx context.Context,
	logger *slog.Logger,
	srv *ingest.Server,
	sp *spool.DurableSpool,
	channels []string,
	capabilities []telemetry.ChannelStatus,
) {
	statusMap := make(map[string]string, len(capabilities))
	for _, c := range capabilities {
		statusMap[c.Channel] = c.Status
	}
	checkpoints := sp.LoadWinlogCheckpoints()
	poll := func() {
		updated := false
		for _, ch := range channels {
			ch = strings.TrimSpace(ch)
			if ch == "" {
				continue
			}
			if st, ok := statusMap[ch]; ok && (st == "ACCESS_DENIED" || st == "NOT_INSTALLED" || st == "UNSUPPORTED_OS") {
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

func runLinuxLogLoop(ctx context.Context, logger *slog.Logger, srv *ingest.Server, hostname string, sources []string) {
	if runtime.GOOS != "linux" {
		return
	}
	seenAuth := make(map[string]struct{})
	poll := func() {
		for _, src := range sources {
			src = strings.TrimSpace(strings.ToLower(src))
			switch src {
			case "journald":
				if evs, err := linuxlog.ReadJournaldRecent(ctx, 20); err == nil {
					for _, ev := range evs {
						_, _ = srv.Enqueue(ev)
					}
				}
			case "auth":
				for _, path := range []string{"/var/log/auth.log", "/var/log/secure"} {
					if lines, err := linuxlog.ReadTailLines(path, 25); err == nil {
						for _, line := range lines {
							if _, dup := seenAuth[line]; dup {
								continue
							}
							if len(seenAuth) > 5000 {
								seenAuth = make(map[string]struct{})
							}
							seenAuth[line] = struct{}{}
							if ev, pErr := linuxlog.ParseAuthLogLine(line, hostname); pErr == nil {
								_, _ = srv.Enqueue(ev)
							}
						}
						break
					}
				}
			case "auditd":
				if lines, err := linuxlog.ReadTailLines("/var/log/audit/audit.log", 25); err == nil {
					for _, line := range lines {
						if ev, pErr := linuxlog.ParseAuditdLine(line, hostname); pErr == nil {
							_, _ = srv.Enqueue(ev)
						}
					}
				}
			}
		}
	}
	poll()
	ticker := time.NewTicker(5 * time.Second)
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
