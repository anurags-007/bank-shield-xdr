//go:build windows

package winlog

import (
	"context"
	"encoding/xml"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

var allowedChannels = map[string]bool{
	"Application": true,
	"System":      true,
	"Security":    true,
	"Microsoft-Windows-Windows Defender/Operational": true,
	"Microsoft-Windows-PowerShell/Operational":       true,
	"Microsoft-Windows-Sysmon/Operational":           true,
}

// DefaultProbeChannels returns the supported Windows Event Log channels in deterministic order.
func DefaultProbeChannels() []string {
	return []string{
		"Application",
		"System",
		"Security",
		"Microsoft-Windows-Windows Defender/Operational",
		"Microsoft-Windows-PowerShell/Operational",
		"Microsoft-Windows-Sysmon/Operational",
	}
}

type xmlEvents struct {
	Events []xmlEvent `xml:"Event"`
}

type xmlEventDataItem struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     int    `xml:"EventID"`
		Level       int    `xml:"Level"`
		EventRecord int64  `xml:"EventRecordID"`
		Computer    string `xml:"Computer"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []xmlEventDataItem `xml:"Data"`
	} `xml:"EventData"`
}

var safeEventDataAllowlist = map[string]bool{
	"Image":           true,
	"ParentImage":     true,
	"ProcessId":       true,
	"LogonType":       true,
	"DestinationIp":   true,
	"DestinationPort": true,
	"SignatureName":   true,
	"ThreatName":      true,
	"CommandLine":     true,
	"ScriptName":      true,
}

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

// ParseChannelXML parses bounded Windows Event XML safely, rejecting DOCTYPE/ENTITY declarations.
func ParseChannelXML(channel string, rawXML []byte, minRecordID int64) ([]telemetry.Event, int64, error) {
	if !allowedChannels[channel] {
		return nil, minRecordID, errors.New("unauthorized Windows event channel")
	}
	if len(rawXML) > 4<<20 {
		return nil, minRecordID, errors.New("payload of windows event XML exceeds 4 MiB safety limit")
	}
	upperProbe := strings.ToUpper(string(rawXML))
	if strings.Contains(upperProbe, "<!DOCTYPE") || strings.Contains(upperProbe, "<!ENTITY") {
		return nil, minRecordID, errors.New("unsafe XML DTD/ENTITY declaration rejected")
	}
	wrapped := "<Events>" + strings.TrimSpace(string(rawXML)) + "</Events>"
	var parsed xmlEvents
	if err := xml.Unmarshal([]byte(wrapped), &parsed); err != nil {
		return nil, minRecordID, err
	}

	var result []telemetry.Event
	maxSeen := minRecordID
	if len(parsed.Events) > 0 {
		newest := parsed.Events[0].System.EventRecord
		// Handle Windows Event Log clear/rollover where record IDs reset below checkpoint
		if newest < minRecordID {
			minRecordID = 0
			maxSeen = 0
		}
	}
	slug := strings.NewReplacer("/", "-", " ", "-").Replace(strings.ToLower(channel))
	for _, ev := range parsed.Events {
		if ev.System.EventRecord <= minRecordID {
			continue
		}
		if ev.System.EventRecord > maxSeen {
			maxSeen = ev.System.EventRecord
		}
		sev := "INFO"
		switch ev.System.Level {
		case 1:
			sev = "CRITICAL"
		case 2:
			sev = "HIGH"
		case 3:
			sev = "MEDIUM"
		}
		meta := map[string]any{
			"channel":         channel,
			"event_id":        ev.System.EventID,
			"event_record_id": ev.System.EventRecord,
			"host_redacted":   true,
			"provider":        telemetry.SanitizeText(ev.System.Provider.Name, 120),
		}
		for _, item := range ev.EventData.Data {
			if safeEventDataAllowlist[item.Name] && strings.TrimSpace(item.Value) != "" {
				key := strings.ToLower(item.Name)
				meta[key] = telemetry.SanitizeText(item.Value, 160)
				if key == "image" {
					meta["process_name"] = telemetry.SanitizeText(item.Value, 120)
				}
			}
		}
		te := telemetry.Event{
			EventID:       "win-" + slug + "-" + strconv.FormatInt(ev.System.EventRecord, 10),
			SchemaVersion: telemetry.SchemaVersion,
			SourceType:    "windows_event_log",
			SourceName:    channel,
			EventType:     "WIN_EVT_" + strconv.Itoa(ev.System.EventID),
			Severity:      sev,
			TimestampUTC:  ev.System.TimeCreated.SystemTime,
			Summary:       telemetry.SanitizeText(ev.System.Provider.Name+" EventID="+strconv.Itoa(ev.System.EventID), 255),
			Metadata:      meta,
		}
		te.NormalizeAndRedact()
		result = append(result, te)
	}
	return result, maxSeen, nil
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
