package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/config"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

// Client performs SSRF-checked, TLS-verified enrollment, registration, heartbeats, and inventory uploads.
type Client struct {
	httpClient   *http.Client
	enrollURL    string
	rotateURL    string
	registerURL  string
	heartbeatURL string
	inventoryURL string
	token        string
	tokenFile    string
	credFile     string
	credMu       sync.RWMutex
	activeCred   string
	maxRetries   int
}

type enrollResponse struct {
	AgentID           string `json:"agent_id"`
	AgentCredential   string `json:"agent_credential"`
	CredentialVersion int    `json:"credential_version"`
}

func NewClient(cfg config.Config, tlsCfg *tls.Config) (*Client, error) {
	for _, u := range []string{cfg.EnrollURL, cfg.RotateURL, cfg.RegisterURL, cfg.HeartbeatURL, cfg.InventoryURL} {
		if u != "" {
			if err := config.ValidateForwardURL(u, cfg.AllowLoopbackURL); err != nil {
				return nil, err
			}
		}
	}
	tr := &http.Transport{
		Proxy:           nil, // block HTTP_PROXY/HTTPS_PROXY hijack
		TLSClientConfig: tlsCfg,
	}
	retries := cfg.MaxRetries
	if retries <= 0 {
		retries = 2
	}
	c := &Client{
		httpClient: &http.Client{
			Timeout:   cfg.ForwardTimeout,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		enrollURL:    cfg.EnrollURL,
		rotateURL:    cfg.RotateURL,
		registerURL:  cfg.RegisterURL,
		heartbeatURL: cfg.HeartbeatURL,
		inventoryURL: cfg.InventoryURL,
		token:        cfg.ForwardToken,
		tokenFile:    cfg.ForwardTokenFile,
		credFile:     cfg.AgentCredentialFile,
		maxRetries:   retries,
	}
	if cfg.AgentCredentialFile != "" {
		if saved := config.ResolveBearerToken("", cfg.AgentCredentialFile); saved != "" {
			c.activeCred = saved
		}
	}
	return c, nil
}

// CurrentToken returns the scoped per-agent credential (`bsxag_...`) if enrolled, else configured token.
func (c *Client) CurrentToken() string {
	c.credMu.RLock()
	active := c.activeCred
	c.credMu.RUnlock()
	if active != "" {
		return active
	}
	if c.credFile != "" {
		if saved := config.ResolveBearerToken("", c.credFile); saved != "" {
			c.credMu.Lock()
			c.activeCred = saved
			c.credMu.Unlock()
			return saved
		}
	}
	return config.ResolveBearerToken(c.token, c.tokenFile)
}

func (c *Client) storeCredential(cred string) {
	cleaned := strings.TrimSpace(cred)
	if cleaned == "" {
		return
	}
	c.credMu.Lock()
	c.activeCred = cleaned
	c.credMu.Unlock()
	if c.credFile != "" {
		cleanDest := filepath.Clean(c.credFile)
		_ = os.MkdirAll(filepath.Dir(cleanDest), 0o700)
		tmp := cleanDest + ".tmp"
		if err := os.WriteFile(tmp, []byte(cleaned+"\n"), 0o600); err == nil {
			_ = os.Rename(tmp, cleanDest)
		}
	}
}

// Enroll exchanges a single-use administrator enrollment token for a scoped per-agent credential.
func (c *Client) Enroll(ctx context.Context, reg telemetry.AgentRegistration, enrollmentToken string) (string, int, error) {
	if c.enrollURL == "" {
		return "", 0, errors.New("enroll URL not configured")
	}
	if strings.TrimSpace(enrollmentToken) == "" {
		return "", 0, errors.New("enrollment token is empty")
	}
	reqBody := map[string]any{
		"enrollment_token": strings.TrimSpace(enrollmentToken),
		"agent_id":         reg.AgentID,
		"hostname":         reg.Hostname,
		"os_family":        reg.OSFamily,
		"os_version":       reg.OSVersion,
		"arch":             reg.Arch,
		"agent_version":    reg.AgentVersion,
		"ip_address":       reg.IPAddress,
		"capabilities":     reg.Capabilities,
		"collect_modules":  reg.CollectModules,
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.enrollURL, bytes.NewReader(raw))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	respRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("agent enroll returned HTTP %d", resp.StatusCode)
	}
	var out enrollResponse
	if err := json.Unmarshal(respRaw, &out); err != nil {
		return "", 0, err
	}
	if strings.TrimSpace(out.AgentCredential) == "" {
		return "", 0, errors.New("enroll response missing agent_credential")
	}
	c.storeCredential(out.AgentCredential)
	return out.AgentCredential, out.CredentialVersion, nil
}

// RotateCredential rotates the active per-agent credential before expiry.
func (c *Client) RotateCredential(ctx context.Context, agentID string) (string, int, error) {
	if c.rotateURL == "" {
		return "", 0, errors.New("rotate URL not configured")
	}
	tok := c.CurrentToken()
	if tok == "" {
		return "", 0, errors.New("no active credential to rotate")
	}
	raw, _ := json.Marshal(map[string]any{"agent_id": agentID})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.rotateURL, bytes.NewReader(raw))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	respRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("credential rotate returned HTTP %d", resp.StatusCode)
	}
	var out enrollResponse
	if err := json.Unmarshal(respRaw, &out); err != nil {
		return "", 0, err
	}
	c.storeCredential(out.AgentCredential)
	return out.AgentCredential, out.CredentialVersion, nil
}

func (c *Client) Register(ctx context.Context, reg telemetry.AgentRegistration) error {
	if c.registerURL == "" {
		return nil
	}
	return c.postJSON(ctx, c.registerURL, reg)
}

func (c *Client) SendHeartbeat(ctx context.Context, hb telemetry.AgentHeartbeat) error {
	if c.heartbeatURL == "" {
		return nil
	}
	return c.postJSON(ctx, c.heartbeatURL, hb)
}

func (c *Client) SendInventory(ctx context.Context, snap telemetry.HostInventorySnapshot) error {
	if c.inventoryURL == "" {
		return nil
	}
	snap.Sanitize(150)
	return c.postJSON(ctx, c.inventoryURL, snap)
}

func (c *Client) postJSON(ctx context.Context, targetURL string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < c.maxRetries; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if tok := c.CurrentToken(); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := c.httpClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("agent endpoint returned HTTP %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(40*(attempt+1)) * time.Millisecond):
		}
	}
	return lastErr
}
