//go:build !linux

package linuxlog

import (
	"context"
	"errors"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

func ProbeLinuxSources(_ context.Context) []telemetry.ChannelStatus {
	return []telemetry.ChannelStatus{
		{Channel: "linux_journald", Status: "UNSUPPORTED_OS"},
		{Channel: "linux_auth_log", Status: "UNSUPPORTED_OS"},
		{Channel: "linux_auditd", Status: "UNSUPPORTED_OS"},
	}
}

func ReadJournaldRecent(_ context.Context, _ int) ([]telemetry.Event, error) {
	return nil, errors.New("linux journald adapter unavailable on non-Linux host")
}

func ReadTailLines(_ string, _ int) ([]string, error) {
	return nil, errors.New("linux log tailing unavailable on non-Linux host")
}
