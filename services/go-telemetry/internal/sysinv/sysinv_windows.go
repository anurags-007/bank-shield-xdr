//go:build windows

package sysinv

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

// Options controls which read-only collectors run for a host snapshot.
type Options struct {
	CollectProcesses      bool
	CollectServices       bool
	CollectSoftware       bool
	CollectNetwork        bool
	CollectSecurityStatus bool
	MaxItems              int
}

type winInvPayload struct {
	OSVersion          string                   `json:"os_version"`
	SysMemoryTotalMB   float64                  `json:"sys_memory_total_mb"`
	SysMemoryUsedPct   float64                  `json:"sys_memory_used_pct"`
	DiskUsedPct        float64                  `json:"disk_used_pct"`
	Processes          []telemetry.ProcessMeta  `json:"processes"`
	Services           []telemetry.ServiceMeta  `json:"services"`
	Software           []telemetry.SoftwareItem `json:"software"`
	FirewallEnabled    string                   `json:"firewall_enabled"`
	AVEnabled          string                   `json:"av_enabled"`
	RealtimeProtection string                   `json:"realtime_protection"`
}

// CollectSnapshot performs strictly read-only Windows host metadata collection within bounded timeouts.
func CollectSnapshot(ctx context.Context, agentID string, startedAt time.Time, opts Options) telemetry.HostInventorySnapshot {
	maxItems := opts.MaxItems
	if maxItems <= 0 {
		maxItems = 120
	}
	hostname, _ := os.Hostname()
	snap := telemetry.HostInventorySnapshot{
		AgentID:        agentID,
		Hostname:       hostname,
		OSFamily:       "WINDOWS",
		OSVersion:      runtime.GOOS + "/" + runtime.GOARCH,
		IPAddress:      ResolvePrimaryIP(),
		CollectedAtUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Resources:      RuntimeBaseMetrics(startedAt),
		SecurityPosture: telemetry.SecurityPosture{
			FirewallEnabled:    "UNKNOWN",
			AVEnabled:          "UNKNOWN",
			RealtimeProtection: "UNKNOWN",
			AuditdActive:       "NOT_APPLICABLE",
		},
	}

	psScript := `$ErrorActionPreference='SilentlyContinue';
$os=Get-CimInstance Win32_OperatingSystem;
$disk=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'";
$memTot=if($os){[math]::Round($os.TotalVisibleMemorySize/1024,1)}else{0};
$memFree=if($os){[math]::Round($os.FreePhysicalMemory/1024,1)}else{0};
$memPct=if($memTot -gt 0){[math]::Round((($memTot-$memFree)/$memTot)*100,1)}else{0};
$diskPct=if($disk -and $disk.Size -gt 0){[math]::Round((($disk.Size-$disk.FreeSpace)/$disk.Size)*100,1)}else{0};
$procs=@(Get-CimInstance Win32_Process | Select-Object -First 80 @{N='pid';E={[int]$_.ProcessId}},@{N='ppid';E={[int]$_.ParentProcessId}},@{N='name';E={$_.Name}},@{N='executable';E={$_.ExecutablePath}},@{N='command_line_redacted';E={$_.CommandLine}});
$svcs=@(Get-Service | Select-Object -First 80 @{N='name';E={$_.Name}},@{N='display_name';E={$_.DisplayName}},@{N='status';E={$_.Status.ToString()}},@{N='start_mode';E={$_.StartType.ToString()}});
$sw=@();
$paths=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*');
$sw=@(Get-ItemProperty $paths | Where-Object {$_.DisplayName} | Select-Object -First 120 @{N='name';E={$_.DisplayName}},@{N='version';E={if($_.DisplayVersion){$_.DisplayVersion}else{'unknown'}}},@{N='publisher';E={$_.Publisher}},@{N='package_source';E={'windows_registry'}});
$mp=$null; try{$mp=Get-MpComputerStatus}catch{};
$fw='UNKNOWN'; try{$fwOn=@(Get-NetFirewallProfile | Where-Object {$_.Enabled -eq $true}).Count; $fw=if($fwOn -gt 0){'ENABLED'}else{'DISABLED'}}catch{};
[PSCustomObject]@{
  os_version=if($os){"$($os.Caption) $($os.Version)"}else{'Windows'};
  sys_memory_total_mb=$memTot;
  sys_memory_used_pct=$memPct;
  disk_used_pct=$diskPct;
  processes=$procs;
  services=$svcs;
  software=$sw;
  firewall_enabled=$fw;
  av_enabled=if($mp){if($mp.AntivirusEnabled){'ENABLED'}else{'DISABLED'}}else{'UNKNOWN'};
  realtime_protection=if($mp){if($mp.RealTimeProtectionEnabled){'ENABLED'}else{'DISABLED'}}else{'UNKNOWN'}
} | ConvertTo-Json -Depth 3 -Compress`

	qCtx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	// #nosec G204 -- constant PowerShell read-only inspection snippet, zero user interpolation
	out, err := exec.CommandContext(qCtx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psScript).Output()
	if err == nil && len(out) > 2 {
		var p winInvPayload
		if jErr := json.Unmarshal(out, &p); jErr == nil {
			if p.OSVersion != "" {
				snap.OSVersion = p.OSVersion
			}
			snap.Resources.SysMemoryTotalMB = p.SysMemoryTotalMB
			snap.Resources.SysMemoryUsedPct = p.SysMemoryUsedPct
			snap.Resources.DiskUsedPct = p.DiskUsedPct
			if opts.CollectProcesses {
				snap.Processes = p.Processes
			}
			if opts.CollectServices {
				snap.Services = p.Services
			}
			if opts.CollectSoftware {
				snap.Software = p.Software
			}
			if opts.CollectSecurityStatus {
				snap.SecurityPosture.FirewallEnabled = p.FirewallEnabled
				snap.SecurityPosture.AVEnabled = p.AVEnabled
				snap.SecurityPosture.RealtimeProtection = p.RealtimeProtection
				snap.SecurityPosture.Detail = "Read-only Windows Registry + Defender/Firewall posture check"
			}
		}
	}

	if opts.CollectNetwork {
		nCtx, nCancel := context.WithTimeout(ctx, 3*time.Second)
		defer nCancel()
		// #nosec G204 -- static arguments only
		if netOut, nErr := exec.CommandContext(nCtx, "netstat.exe", "-ano").Output(); nErr == nil {
			snap.Sockets = ParseNetstatLines(string(netOut), maxItems)
		}
	}
	if strings.TrimSpace(snap.OSVersion) == "" {
		snap.OSVersion = "Windows"
	}
	snap.Sanitize(maxItems)
	return snap
}
