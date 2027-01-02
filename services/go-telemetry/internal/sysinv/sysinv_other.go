//go:build !windows && !linux

package sysinv

import (
	"context"
	"os"
	"runtime"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

type Options struct {
	CollectProcesses      bool
	CollectServices       bool
	CollectSoftware       bool
	CollectNetwork        bool
	CollectSecurityStatus bool
	MaxItems              int
}

func CollectSnapshot(_ context.Context, agentID string, startedAt time.Time, opts Options) telemetry.HostInventorySnapshot {
	hostname, _ := os.Hostname()
	snap := telemetry.HostInventorySnapshot{
		AgentID:        agentID,
		Hostname:       hostname,
		OSFamily:       runtime.GOOS,
		OSVersion:      runtime.GOOS + "/" + runtime.GOARCH,
		IPAddress:      ResolvePrimaryIP(),
		CollectedAtUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Resources:      RuntimeBaseMetrics(startedAt),
	}
	snap.Sanitize(opts.MaxItems)
	return snap
}
