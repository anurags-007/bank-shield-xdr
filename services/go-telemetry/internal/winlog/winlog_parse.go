package winlog

import (
	"encoding/xml"
	"errors"
	"strconv"
	"strings"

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
