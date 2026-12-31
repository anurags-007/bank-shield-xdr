package telemetry

// ChannelStatus captures honest availability/permission status for an event log channel.
type ChannelStatus struct {
	Channel string `json:"channel"`
	Status  string `json:"status"` // AVAILABLE | ACCESS_DENIED | NOT_INSTALLED | UNSUPPORTED_OS | ERROR
	Detail  string `json:"detail,omitempty"`
}

// AgentRegistration is sent by the Go collector on startup to enroll/update agent metadata.
type AgentRegistration struct {
	AgentID        string          `json:"agent_id"`
	Hostname       string          `json:"hostname"`
	OSFamily       string          `json:"os_family"`
	OSVersion      string          `json:"os_version"`
	Arch           string          `json:"arch"`
	AgentVersion   string          `json:"agent_version"`
	IPAddress      string          `json:"ip_address"`
	Capabilities   []ChannelStatus `json:"capabilities"`
	CollectModules []string        `json:"collect_modules"`
	StartedAtUTC   string          `json:"started_at_utc"`
}

// AgentHeartbeat reports bounded runtime health, collector spool counters, and resource metrics.
type AgentHeartbeat struct {
	AgentID        string          `json:"agent_id"`
	Hostname       string          `json:"hostname"`
	OSFamily       string          `json:"os_family"`
	Status         string          `json:"status"`
	UptimeSeconds  int64           `json:"uptime_seconds"`
	QueueDepth     int             `json:"queue_depth"`
	SpoolPending   int             `json:"spool_pending"`
	ForwardedTotal uint64          `json:"forwarded_total"`
	DLQTotal       uint64          `json:"dlq_total"`
	Goroutines     int             `json:"goroutines"`
	HeapAllocBytes uint64          `json:"heap_alloc_bytes"`
	CPUPercentEst  float64         `json:"cpu_percent_est"`
	MemoryUsedPct  float64         `json:"memory_used_pct"`
	DiskUsedPct    float64         `json:"disk_used_pct"`
	Channels       []ChannelStatus `json:"channels,omitempty"`
	TimestampUTC   string          `json:"timestamp_utc"`
}

// ProcessMeta represents read-only sanitized metadata of an observed host process (no secrets/keylogging).
type ProcessMeta struct {
	PID                 int    `json:"pid"`
	PPID                int    `json:"ppid,omitempty"`
	Name                string `json:"name"`
	Executable          string `json:"executable,omitempty"`
	CommandLineRedacted string `json:"command_line_redacted,omitempty"`
	UserName            string `json:"username,omitempty"`
}

// ServiceMeta represents read-only OS service state.
type ServiceMeta struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	Status      string `json:"status"`
	StartMode   string `json:"start_mode,omitempty"`
}

// SoftwareItem represents installed software package/registry metadata.
type SoftwareItem struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Publisher     string `json:"publisher,omitempty"`
	PackageSource string `json:"package_source"`
}

// NetworkSocketMeta represents metadata-only network sockets (no payload inspection).
type NetworkSocketMeta struct {
	Protocol   string `json:"protocol"`
	LocalAddr  string `json:"local_addr"`
	LocalPort  int    `json:"local_port"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	State      string `json:"state"`
	PID        int    `json:"pid,omitempty"`
}

// SecurityPosture summarizes read-only local defense controls without altering policy.
type SecurityPosture struct {
	FirewallEnabled    string `json:"firewall_enabled"`
	AVEnabled          string `json:"av_enabled"`
	RealtimeProtection string `json:"realtime_protection"`
	AuditdActive       string `json:"auditd_active"`
	Detail             string `json:"detail,omitempty"`
}

// ResourceMetrics captures host CPU/RAM/disk/Go-runtime utilization.
type ResourceMetrics struct {
	CPUCount         int     `json:"cpu_count"`
	GoRoutines       int     `json:"goroutines"`
	HeapAllocBytes   uint64  `json:"heap_alloc_bytes"`
	SysMemoryTotalMB float64 `json:"sys_memory_total_mb"`
	SysMemoryUsedPct float64 `json:"sys_memory_used_pct"`
	DiskUsedPct      float64 `json:"disk_used_pct"`
	LoadAvg1M        float64 `json:"load_avg_1m"`
	UptimeSeconds    int64   `json:"uptime_seconds"`
}

// HostInventorySnapshot holds bounded read-only endpoint asset & posture telemetry.
type HostInventorySnapshot struct {
	AgentID         string              `json:"agent_id"`
	Hostname        string              `json:"hostname"`
	OSFamily        string              `json:"os_family"`
	OSVersion       string              `json:"os_version"`
	IPAddress       string              `json:"ip_address"`
	CollectedAtUTC  string              `json:"collected_at_utc"`
	Resources       ResourceMetrics     `json:"resources"`
	SecurityPosture SecurityPosture     `json:"security_posture"`
	Processes       []ProcessMeta       `json:"processes"`
	Services        []ServiceMeta       `json:"services"`
	Software        []SoftwareItem      `json:"software"`
	Sockets         []NetworkSocketMeta `json:"sockets"`
	Channels        []ChannelStatus     `json:"channels"`
}

// Sanitize enforces control-character removal, secret redaction, and slice caps.
func (s *HostInventorySnapshot) Sanitize(maxItems int) {
	if maxItems <= 0 {
		maxItems = 120
	}
	s.AgentID = SanitizeText(s.AgentID, 64)
	s.Hostname = SanitizeText(s.Hostname, 128)
	s.OSFamily = SanitizeText(s.OSFamily, 32)
	s.OSVersion = SanitizeText(s.OSVersion, 128)
	s.IPAddress = SanitizeText(s.IPAddress, 64)
	s.SecurityPosture.Detail = SanitizeText(s.SecurityPosture.Detail, 255)
	if len(s.Processes) > maxItems {
		s.Processes = s.Processes[:maxItems]
	}
	for i := range s.Processes {
		s.Processes[i].Name = SanitizeText(s.Processes[i].Name, 120)
		s.Processes[i].Executable = SanitizeText(s.Processes[i].Executable, 200)
		s.Processes[i].CommandLineRedacted = SanitizeText(s.Processes[i].CommandLineRedacted, 160)
		s.Processes[i].UserName = SanitizeText(s.Processes[i].UserName, 80)
	}
	if len(s.Services) > maxItems {
		s.Services = s.Services[:maxItems]
	}
	for i := range s.Services {
		s.Services[i].Name = SanitizeText(s.Services[i].Name, 100)
		s.Services[i].DisplayName = SanitizeText(s.Services[i].DisplayName, 140)
		s.Services[i].Status = SanitizeText(s.Services[i].Status, 32)
		s.Services[i].StartMode = SanitizeText(s.Services[i].StartMode, 32)
	}
	if len(s.Software) > maxItems {
		s.Software = s.Software[:maxItems]
	}
	for i := range s.Software {
		s.Software[i].Name = SanitizeText(s.Software[i].Name, 140)
		s.Software[i].Version = SanitizeText(s.Software[i].Version, 64)
		s.Software[i].Publisher = SanitizeText(s.Software[i].Publisher, 120)
		s.Software[i].PackageSource = SanitizeText(s.Software[i].PackageSource, 32)
	}
	if len(s.Sockets) > maxItems {
		s.Sockets = s.Sockets[:maxItems]
	}
	for i := range s.Sockets {
		s.Sockets[i].Protocol = SanitizeText(s.Sockets[i].Protocol, 16)
		s.Sockets[i].LocalAddr = SanitizeText(s.Sockets[i].LocalAddr, 64)
		s.Sockets[i].RemoteAddr = SanitizeText(s.Sockets[i].RemoteAddr, 64)
		s.Sockets[i].State = SanitizeText(s.Sockets[i].State, 24)
	}
}
