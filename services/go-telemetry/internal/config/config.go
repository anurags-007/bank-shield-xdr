package config

import (
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var cgnatCIDR = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}()

// Config holds bounded, fail-closed settings for the Go telemetry collector.
type Config struct {
	ListenAddr            string
	ForwardURL            string
	EnrollURL             string
	RotateURL             string
	RegisterURL           string
	HeartbeatURL          string
	InventoryURL          string
	IngestToken           string
	ForwardToken          string
	ForwardTokenFile      string
	EnrollmentToken       string
	AgentCredentialFile   string
	SpoolDir              string
	AgentID               string
	AgentVersion          string
	MaxBodyBytes          int64
	QueueCapacity         int
	WorkerCount           int
	RateLimitPerMin       int
	ReadTimeout           time.Duration
	WriteTimeout          time.Duration
	ForwardTimeout        time.Duration
	HeartbeatInterval     time.Duration
	InventoryInterval     time.Duration
	MaxRetries            int
	MaxMemoryMB           int64
	MaxSnapshotItems      int
	AllowLoopbackURL      bool
	EnableEndpointAgent   bool
	CollectProcesses      bool
	CollectServices       bool
	CollectSoftware       bool
	CollectNetwork        bool
	CollectSecurityStatus bool
	EnableLinuxJournald   bool
	EnableLinuxAuthLog    bool
	EnableLinuxAuditd     bool
	TLSCertFile           string
	TLSKeyFile            string
	TLSClientCAFile       string
	BackendCAFile         string
}

// DefaultConfig returns safe Profile A defaults bound to localhost.
func DefaultConfig() Config {
	return Config{
		ListenAddr:            "127.0.0.1:8090",
		ForwardURL:            "http://127.0.0.1:8000/api/v1/security-events/ingest/batch",
		SpoolDir:              "./data/go_spool",
		AgentVersion:          "2.1.0-go",
		MaxBodyBytes:          1 << 20, // 1 MiB
		QueueCapacity:         4096,
		WorkerCount:           4,
		RateLimitPerMin:       600,
		ReadTimeout:           5 * time.Second,
		WriteTimeout:          10 * time.Second,
		ForwardTimeout:        5 * time.Second,
		HeartbeatInterval:     30 * time.Second,
		InventoryInterval:     5 * time.Minute,
		MaxRetries:            3,
		MaxMemoryMB:           256,
		MaxSnapshotItems:      120,
		AllowLoopbackURL:      true,
		CollectProcesses:      true,
		CollectServices:       true,
		CollectSoftware:       true,
		CollectNetwork:        true,
		CollectSecurityStatus: true,
	}
}

// Validate checks SSRF, token, TLS, and resource bounds.
func (c Config) Validate() error {
	if strings.TrimSpace(c.IngestToken) == "" || len(c.IngestToken) < 16 {
		return errors.New("IngestToken must be at least 16 characters")
	}
	if c.MaxBodyBytes <= 0 || c.MaxBodyBytes > 16<<20 {
		return errors.New("MaxBodyBytes out of safe bounds")
	}
	if c.QueueCapacity <= 0 || c.WorkerCount <= 0 {
		return errors.New("QueueCapacity and WorkerCount must be positive")
	}
	if c.MaxRetries < 0 || c.MaxRetries > 20 {
		return errors.New("MaxRetries must be between 0 and 20")
	}
	if c.MaxMemoryMB < 0 || c.MaxMemoryMB > 4096 {
		return errors.New("MaxMemoryMB must be between 0 and 4096")
	}
	if c.MaxSnapshotItems <= 0 || c.MaxSnapshotItems > 500 {
		return errors.New("MaxSnapshotItems must be between 1 and 500")
	}
	if (c.TLSCertFile != "" && c.TLSKeyFile == "") || (c.TLSCertFile == "" && c.TLSKeyFile != "") {
		return errors.New("both TLSCertFile and TLSKeyFile must be set when TLS is enabled")
	}
	for _, rawURL := range []string{c.ForwardURL, c.EnrollURL, c.RotateURL, c.RegisterURL, c.HeartbeatURL, c.InventoryURL} {
		if rawURL != "" {
			if err := ValidateForwardURL(rawURL, c.AllowLoopbackURL); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResolveBearerToken reads an explicitly configured non-symlink token file (<= 8 KiB)
// so long-running collectors pick up rotated short-lived JWTs without disk-stored refresh secrets.
func ResolveBearerToken(staticToken, tokenFile string) string {
	cleaned := strings.TrimSpace(tokenFile)
	if cleaned != "" {
		cleanPath := filepath.Clean(cleaned)
		if info, err := os.Lstat(cleanPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= 8192 {
			// #nosec G304 -- operator-configured regular token file <= 8 KiB
			if raw, rErr := os.ReadFile(cleanPath); rErr == nil {
				if tok := strings.TrimSpace(string(raw)); tok != "" {
					return tok
				}
			}
		}
	}
	return strings.TrimSpace(staticToken)
}

// ValidateForwardURL blocks SSRF targets (cloud metadata, credentials in URL, non-HTTP(S)).
func ValidateForwardURL(rawURL string, allowLoopback bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || len(trimmed) > 2048 || strings.Contains(trimmed, "\\") {
		return errors.New("forward URL is empty, oversized, or contains backslashes")
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f {
			return errors.New("forward URL contains illegal whitespace or control characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return err
	}
	if u.Scheme != "https" && !(allowLoopback && u.Scheme == "http") {
		return errors.New("forward URL must use HTTPS (HTTP allowed only for loopback)")
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return errors.New("forward URL must not embed credentials")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return errors.New("forward URL missing hostname")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return errors.New("forward URL targets forbidden link-local/metadata/unspecified IP")
		}
		if ip4 := ip.To4(); ip4 != nil && cgnatCIDR != nil && cgnatCIDR.Contains(ip4) {
			return errors.New("forward URL targets RFC 6598 CGNAT address")
		}
		if ip.IsLoopback() {
			if !allowLoopback {
				return errors.New("loopback forward URL disabled")
			}
			return nil
		}
		if ip.IsPrivate() && !allowLoopback {
			return errors.New("private forward URL disabled")
		}
	} else if (host == "localhost" || host == "metadata.google.internal" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal")) && (!allowLoopback || host == "metadata.google.internal") {
		return errors.New("localhost/internal forward URL disabled")
	}
	return nil
}
