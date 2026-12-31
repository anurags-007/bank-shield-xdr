//go:build linux

package sysinv

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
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

// CollectSnapshot performs read-only Linux /proc, package manager, and systemd inspection.
func CollectSnapshot(ctx context.Context, agentID string, startedAt time.Time, opts Options) telemetry.HostInventorySnapshot {
	maxItems := opts.MaxItems
	if maxItems <= 0 {
		maxItems = 120
	}
	hostname, _ := os.Hostname()
	snap := telemetry.HostInventorySnapshot{
		AgentID:        agentID,
		Hostname:       hostname,
		OSFamily:       "LINUX",
		OSVersion:      readLinuxOSVersion(),
		IPAddress:      ResolvePrimaryIP(),
		CollectedAtUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Resources:      RuntimeBaseMetrics(startedAt),
		SecurityPosture: telemetry.SecurityPosture{
			FirewallEnabled:    "UNKNOWN",
			AVEnabled:          "NOT_APPLICABLE",
			RealtimeProtection: "NOT_APPLICABLE",
			AuditdActive:       checkSystemctlActive(ctx, "auditd"),
		},
	}

	if totalMB, usedPct := readMemInfo(); totalMB > 0 {
		snap.Resources.SysMemoryTotalMB = totalMB
		snap.Resources.SysMemoryUsedPct = usedPct
	}
	if load1 := readLoadAvg(); load1 >= 0 {
		snap.Resources.LoadAvg1M = load1
	}

	if opts.CollectProcesses {
		pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		// #nosec G204 -- constant read-only ps format
		if out, err := exec.CommandContext(pCtx, "ps", "-eo", "pid=,ppid=,user=,comm=,args=").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if len(snap.Processes) >= maxItems {
					break
				}
				fields := strings.Fields(line)
				if len(fields) < 4 {
					continue
				}
				pid, _ := strconv.Atoi(fields[0])
				ppid, _ := strconv.Atoi(fields[1])
				cmd := strings.Join(fields[4:], " ")
				snap.Processes = append(snap.Processes, telemetry.ProcessMeta{
					PID:                 pid,
					PPID:                ppid,
					UserName:            fields[2],
					Name:                fields[3],
					CommandLineRedacted: cmd,
				})
			}
		}
	}

	if opts.CollectSoftware {
		sCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		// #nosec G204 -- fixed dpkg-query arguments
		if out, err := exec.CommandContext(sCtx, "dpkg-query", "-W", "-f=${Package}\t${Version}\n").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if len(snap.Software) >= maxItems {
					break
				}
				parts := strings.SplitN(line, "\t", 2)
				if len(parts) == 2 && parts[0] != "" {
					snap.Software = append(snap.Software, telemetry.SoftwareItem{
						Name:          parts[0],
						Version:       parts[1],
						PackageSource: "dpkg",
					})
				}
			}
		}
	}

	if opts.CollectSecurityStatus {
		if checkSystemctlActive(ctx, "ufw") == "ENABLED" || checkSystemctlActive(ctx, "firewalld") == "ENABLED" {
			snap.SecurityPosture.FirewallEnabled = "ENABLED"
		}
		snap.SecurityPosture.Detail = "Read-only Linux /proc + dpkg + systemd posture"
	}
	if snap.OSVersion == "" {
		snap.OSVersion = runtime.GOOS + "/" + runtime.GOARCH
	}
	snap.Sanitize(maxItems)
	return snap
}

func readLinuxOSVersion() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return "Linux"
}

func readMemInfo() (totalMB float64, usedPct float64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	var totKB, availKB float64
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseFloat(fields[1], 64)
		switch fields[0] {
		case "MemTotal:":
			totKB = val
		case "MemAvailable:":
			availKB = val
		}
	}
	if totKB <= 0 {
		return 0, 0
	}
	return totKB / 1024.0, ((totKB - availKB) / totKB) * 100.0
}

func readLoadAvg() float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return -1
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return -1
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return -1
	}
	return v
}

func checkSystemctlActive(ctx context.Context, unit string) string {
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// #nosec G204 -- constant unit names only
	if err := exec.CommandContext(qCtx, "systemctl", "is-active", "--quiet", unit).Run(); err == nil {
		return "ENABLED"
	}
	return "DISABLED"
}
