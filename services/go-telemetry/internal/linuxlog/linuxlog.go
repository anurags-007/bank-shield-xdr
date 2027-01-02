package linuxlog

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

var (
	auditKvRe = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)=("[^"]*"|[^\s]+)`)
	authSshRe = regexp.MustCompile(`from\s+([0-9a-fA-F:.]+)\s+port\s+(\d+)`)
)

// ParseJournaldJSONLine normalizes a single `journalctl -o json` line with secret redaction.
func ParseJournaldJSONLine(line []byte) (telemetry.Event, error) {
	if len(line) == 0 || len(line) > 256*1024 {
		return telemetry.Event{}, errors.New("journald line empty or oversized")
	}
	var obj map[string]any
	if err := json.Unmarshal(line, &obj); err != nil {
		return telemetry.Event{}, err
	}
	msg := telemetry.SanitizeText(stringField(obj["MESSAGE"]), 255)
	if msg == "" {
		return telemetry.Event{}, errors.New("journald entry missing MESSAGE")
	}
	unit := telemetry.SanitizeText(stringField(obj["_SYSTEMD_UNIT"]), 80)
	comm := telemetry.SanitizeText(stringField(obj["_COMM"]), 80)
	cursor := telemetry.SanitizeText(stringField(obj["__CURSOR"]), 120)
	host := telemetry.SanitizeText(stringField(obj["_HOSTNAME"]), 80)
	pri := stringField(obj["PRIORITY"])
	sev := mapSyslogPriority(pri)

	tsUTC := time.Now().UTC().Format(time.RFC3339Nano)
	if usecStr := stringField(obj["__REALTIME_TIMESTAMP"]); usecStr != "" {
		if usec, err := strconv.ParseInt(usecStr, 10, 64); err == nil && usec > 0 {
			tsUTC = time.UnixMicro(usec).UTC().Format(time.RFC3339Nano)
		}
	}

	evtType := "LINUX_JOURNAL_EVENT"
	lowMsg := strings.ToLower(msg)
	if strings.Contains(lowMsg, "failed password") || strings.Contains(lowMsg, "authentication failure") {
		evtType = "AUTH_LOGIN_FAILED"
		sev = "MEDIUM"
	} else if strings.Contains(lowMsg, "accepted password") || strings.Contains(lowMsg, "accepted publickey") {
		evtType = "AUTH_LOGIN_SUCCESS"
	} else if strings.Contains(lowMsg, "sudo") {
		evtType = "LINUX_SUDO_ACTIVITY"
	}

	ev := telemetry.Event{
		SchemaVersion: telemetry.SchemaVersion,
		EventID:       cursor,
		SourceType:    "syslog",
		SourceName:    defaultStr(unit, "systemd-journald"),
		EventType:     evtType,
		Severity:      sev,
		TimestampUTC:  tsUTC,
		Summary:       msg,
		Metadata: map[string]any{
			"unit":          unit,
			"process_name":  comm,
			"hostname":      host,
			"host_redacted": false,
		},
	}
	ev.NormalizeAndRedact()
	return ev, nil
}

// ParseAuthLogLine parses a standard Linux auth.log / secure line without capturing credentials.
func ParseAuthLogLine(line, hostname string) (telemetry.Event, error) {
	clean := telemetry.SanitizeText(line, 512)
	if clean == "" {
		return telemetry.Event{}, errors.New("empty auth log line")
	}
	low := strings.ToLower(clean)
	evtType := "LINUX_AUTH_LOG"
	sev := "INFO"
	if strings.Contains(low, "failed password") || strings.Contains(low, "invalid user") || strings.Contains(low, "authentication failure") {
		evtType = "AUTH_LOGIN_FAILED"
		sev = "MEDIUM"
	} else if strings.Contains(low, "accepted publickey") || strings.Contains(low, "accepted password") {
		evtType = "AUTH_LOGIN_SUCCESS"
	} else if strings.Contains(low, "sudo:") && (strings.Contains(low, "incorrect password") || strings.Contains(low, "user not in sudoers")) {
		evtType = "PRIV_ESC_DENIED"
		sev = "HIGH"
	} else if strings.Contains(low, "sudo:") {
		evtType = "LINUX_SUDO_COMMAND"
		sev = "LOW"
	}
	srcIP := "127.0.0.1"
	if m := authSshRe.FindStringSubmatch(clean); len(m) >= 2 {
		srcIP = m[1]
	}
	ev := telemetry.Event{
		SchemaVersion: telemetry.SchemaVersion,
		SourceType:    "auth_log",
		SourceName:    "linux-auth-log",
		EventType:     evtType,
		Severity:      sev,
		TimestampUTC:  time.Now().UTC().Format(time.RFC3339Nano),
		Summary:       telemetry.SanitizeText(clean, 255),
		Metadata: map[string]any{
			"ip_address": srcIP,
			"hostname":   telemetry.SanitizeText(hostname, 80),
		},
	}
	ev.NormalizeAndRedact()
	return ev, nil
}

// ParseAuditdLine normalizes an immutable Linux auditd log line into ECS-aligned Event metadata.
func ParseAuditdLine(line, hostname string) (telemetry.Event, error) {
	clean := telemetry.SanitizeText(line, 1024)
	if !strings.Contains(clean, "type=") {
		return telemetry.Event{}, errors.New("not a valid auditd record")
	}
	fields := map[string]string{}
	for _, m := range auditKvRe.FindAllStringSubmatch(clean, 32) {
		fields[strings.ToLower(m[1])] = strings.Trim(m[2], `"`)
	}
	recType := strings.ToUpper(fields["type"])
	if recType == "" {
		recType = "SYSCALL"
	}
	sev := "INFO"
	if strings.EqualFold(fields["res"], "failed") || recType == "USER_ERR" || recType == "ANOM_ABEND" {
		sev = "HIGH"
	} else if recType == "EXECVE" || recType == "SYSCALL" || recType == "USER_AUTH" {
		sev = "LOW"
	}
	comm := telemetry.SanitizeText(fields["comm"], 80)
	exe := telemetry.SanitizeText(fields["exe"], 160)
	evtType := "AUDITD_" + telemetry.SanitizeText(recType, 40)
	if recType == "USER_AUTH" && strings.EqualFold(fields["res"], "failed") {
		evtType = "AUTH_LOGIN_FAILED"
		sev = "MEDIUM"
	}
	ev := telemetry.Event{
		SchemaVersion: telemetry.SchemaVersion,
		SourceType:    "linux_auditd",
		SourceName:    "linux-auditd",
		EventType:     evtType,
		Severity:      sev,
		TimestampUTC:  time.Now().UTC().Format(time.RFC3339Nano),
		Summary:       telemetry.SanitizeText("auditd "+recType+" comm="+comm+" exe="+exe, 255),
		Metadata: map[string]any{
			"type":     recType,
			"syscall":  fields["syscall"],
			"comm":     comm,
			"exe":      exe,
			"uid":      fields["uid"],
			"auid":     fields["auid"],
			"res":      fields["res"],
			"hostname": telemetry.SanitizeText(hostname, 80),
		},
	}
	ev.NormalizeAndRedact()
	return ev, nil
}

func stringField(v any) string {
	s, _ := v.(string)
	return s
}

func defaultStr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func mapSyslogPriority(p string) string {
	switch p {
	case "0", "1", "2":
		return "CRITICAL"
	case "3":
		return "HIGH"
	case "4":
		return "MEDIUM"
	case "5":
		return "LOW"
	default:
		return "INFO"
	}
}
