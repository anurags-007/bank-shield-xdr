//go:build !windows

package winlog

import (
	"context"
	"errors"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

func ReadChannelEvents(_ context.Context, _ string, minRecordID int64, _ int) ([]telemetry.Event, int64, error) {
	return nil, minRecordID, errors.New("windows event log adapter unavailable on non-Windows host")
}

func ProbeChannel(_ context.Context, channel string) telemetry.ChannelStatus {
	return telemetry.ChannelStatus{Channel: channel, Status: "UNSUPPORTED_OS"}
}

func ProbeAllowedChannels(_ context.Context) []telemetry.ChannelStatus {
	return []telemetry.ChannelStatus{
		{Channel: "Application", Status: "UNSUPPORTED_OS"},
		{Channel: "System", Status: "UNSUPPORTED_OS"},
		{Channel: "Security", Status: "UNSUPPORTED_OS"},
		{Channel: "Microsoft-Windows-Windows Defender/Operational", Status: "UNSUPPORTED_OS"},
		{Channel: "Microsoft-Windows-PowerShell/Operational", Status: "UNSUPPORTED_OS"},
		{Channel: "Microsoft-Windows-Sysmon/Operational", Status: "UNSUPPORTED_OS"},
	}
}
