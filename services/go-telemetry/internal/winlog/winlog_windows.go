//go:build windows

package winlog

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

// ProbeChannel checks read-only accessibility of an authorized Windows Event Log channel.
func ProbeChannel(ctx context.Context, channel string) telemetry.ChannelStatus {
	if !allowedChannels[channel] {
		return telemetry.ChannelStatus{Channel: channel, Status: "UNAUTHORIZED"}
	}
	qCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	// #nosec G204 -- channel is strictly allowlisted above and args are fixed
	out, err := exec.CommandContext(qCtx, "wevtutil.exe", "qe", channel, "/c:1", "/rd:true", "/f:xml").CombinedOutput()
	if err == nil {
		return telemetry.ChannelStatus{Channel: channel, Status: "AVAILABLE"}
	}
	low := strings.ToLower(string(out) + " " + err.Error())
	switch {
	case strings.Contains(low, "access is denied"):
		return telemetry.ChannelStatus{Channel: channel, Status: "ACCESS_DENIED", Detail: "Requires Event Log Readers or local admin permission"}
	case strings.Contains(low, "could not be found") || strings.Contains(low, "15007"):
		return telemetry.ChannelStatus{Channel: channel, Status: "NOT_INSTALLED", Detail: "Channel not registered on host"}
	default:
		return telemetry.ChannelStatus{Channel: channel, Status: "ERROR", Detail: telemetry.SanitizeText(err.Error(), 120)}
	}
}

// ProbeAllowedChannels returns read-only status across all Windows channels without modifying audit policies.
func ProbeAllowedChannels(ctx context.Context) []telemetry.ChannelStatus {
	chs := DefaultProbeChannels()
	out := make([]telemetry.ChannelStatus, 0, len(chs))
	for _, ch := range chs {
		out = append(out, ProbeChannel(ctx, ch))
	}
	return out
}

// ReadChannelEvents queries up to maxCount recent events from an authorized Windows Event Log channel.
// Never modifies audit policies or escalates privileges; returns permission errors cleanly.
func ReadChannelEvents(ctx context.Context, channel string, minRecordID int64, maxCount int) ([]telemetry.Event, int64, error) {
	if !allowedChannels[channel] {
		return nil, minRecordID, errors.New("unauthorized Windows event channel")
	}
	if maxCount <= 0 || maxCount > 100 {
		maxCount = 25
	}
	qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// #nosec G204 -- channel is strictly allowlisted above and args are fixed
	cmd := exec.CommandContext(
		qCtx,
		"wevtutil.exe",
		"qe",
		channel,
		"/c:"+strconv.Itoa(maxCount),
		"/rd:true",
		"/f:xml",
	)
	out, err := cmd.Output()
	if err != nil {
		return nil, minRecordID, err
	}
	return ParseChannelXML(channel, out, minRecordID)
}
