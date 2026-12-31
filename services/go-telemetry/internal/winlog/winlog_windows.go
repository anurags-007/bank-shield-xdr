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
}

type xmlEvents struct {
	Events []xmlEvent `xml:"Event"`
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
	wrapped := "<Events>" + strings.TrimSpace(string(out)) + "</Events>"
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
		te := telemetry.Event{
			EventID:       "win-" + strings.ToLower(channel) + "-" + strconv.FormatInt(ev.System.EventRecord, 10),
			SchemaVersion: telemetry.SchemaVersion,
			SourceType:    "windows_event_log",
			SourceName:    channel,
			EventType:     "WIN_EVT_" + strconv.Itoa(ev.System.EventID),
			Severity:      sev,
			TimestampUTC:  ev.System.TimeCreated.SystemTime,
			Summary:       telemetry.SanitizeText(ev.System.Provider.Name+" EventID="+strconv.Itoa(ev.System.EventID), 255),
			Metadata: map[string]any{
				"channel":         channel,
				"event_id":        ev.System.EventID,
				"event_record_id": ev.System.EventRecord,
				"host_redacted":   true,
				"provider":        telemetry.SanitizeText(ev.System.Provider.Name, 120),
			},
		}
		te.NormalizeAndRedact()
		result = append(result, te)
	}
	return result, maxSeen, nil
}
