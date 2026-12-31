//go:build linux

package linuxlog

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

// ProbeLinuxSources inspects read-only availability of journald, auth logs, and auditd.
func ProbeLinuxSources(ctx context.Context) []telemetry.ChannelStatus {
	var statuses []telemetry.ChannelStatus

	jCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := exec.CommandContext(jCtx, "journalctl", "-n", "1", "--no-pager", "-o", "json").Run(); err != nil {
		statuses = append(statuses, telemetry.ChannelStatus{
			Channel: "linux_journald",
			Status:  classifyLinuxErr(err),
			Detail:  telemetry.SanitizeText(err.Error(), 120),
		})
	} else {
		statuses = append(statuses, telemetry.ChannelStatus{Channel: "linux_journald", Status: "AVAILABLE"})
	}

	authFound := false
	for _, p := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if _, err := os.Stat(p); err == nil {
			authFound = true
			if f, oErr := os.Open(p); oErr != nil {
				statuses = append(statuses, telemetry.ChannelStatus{Channel: "linux_auth_log", Status: classifyLinuxErr(oErr), Detail: p})
			} else {
				_ = f.Close()
				statuses = append(statuses, telemetry.ChannelStatus{Channel: "linux_auth_log", Status: "AVAILABLE", Detail: p})
			}
			break
		}
	}
	if !authFound {
		statuses = append(statuses, telemetry.ChannelStatus{Channel: "linux_auth_log", Status: "NOT_INSTALLED"})
	}

	const auditPath = "/var/log/audit/audit.log"
	if _, err := os.Stat(auditPath); err != nil {
		statuses = append(statuses, telemetry.ChannelStatus{Channel: "linux_auditd", Status: "NOT_INSTALLED"})
	} else if f, oErr := os.Open(auditPath); oErr != nil {
		statuses = append(statuses, telemetry.ChannelStatus{Channel: "linux_auditd", Status: classifyLinuxErr(oErr)})
	} else {
		_ = f.Close()
		statuses = append(statuses, telemetry.ChannelStatus{Channel: "linux_auditd", Status: "AVAILABLE"})
	}

	return statuses
}

// ReadJournaldRecent reads up to maxCount recent journald entries read-only.
func ReadJournaldRecent(ctx context.Context, maxCount int) ([]telemetry.Event, error) {
	if maxCount <= 0 || maxCount > 100 {
		maxCount = 25
	}
	qCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	// #nosec G204 -- fixed args and bounded numeric count
	out, err := exec.CommandContext(qCtx, "journalctl", "--no-pager", "-n", strconv.Itoa(maxCount), "-o", "json").Output()
	if err != nil {
		return nil, err
	}
	var events []telemetry.Event
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 0, 16*1024), 512*1024)
	for sc.Scan() {
		if ev, pErr := ParseJournaldJSONLine(sc.Bytes()); pErr == nil {
			events = append(events, ev)
		}
	}
	return events, nil
}

// ReadTailLines reads up to maxLines from the tail of a text log without mapping entire multi-GB files.
func ReadTailLines(path string, maxLines int) ([]string, error) {
	if maxLines <= 0 || maxLines > 200 {
		maxLines = 50
	}
	f, err := os.Open(path) // #nosec G304 -- hardcoded allowlisted log path
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err == nil && info.Size() > 256*1024 {
		_, _ = f.Seek(-256*1024, 2)
	}
	var ring []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for sc.Scan() {
		ring = append(ring, sc.Text())
		if len(ring) > maxLines {
			ring = ring[1:]
		}
	}
	return ring, sc.Err()
}

func classifyLinuxErr(err error) string {
	if os.IsPermission(err) {
		return "ACCESS_DENIED"
	}
	if os.IsNotExist(err) {
		return "NOT_INSTALLED"
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "permission denied") {
		return "ACCESS_DENIED"
	}
	if strings.Contains(low, "executable file not found") {
		return "NOT_INSTALLED"
	}
	return "ERROR"
}
