package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/config"
	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

// Client performs SSRF-checked, TLS-verified registration, heartbeats, and host inventory uploads.
type Client struct {
	httpClient   *http.Client
	registerURL  string
	heartbeatURL string
	inventoryURL string
	token        string
	tokenFile    string
	maxRetries   int
}

func NewClient(cfg config.Config, tlsCfg *tls.Config) (*Client, error) {
	for _, u := range []string{cfg.RegisterURL, cfg.HeartbeatURL, cfg.InventoryURL} {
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
	return &Client{
		httpClient: &http.Client{
			Timeout:   cfg.ForwardTimeout,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		registerURL:  cfg.RegisterURL,
		heartbeatURL: cfg.HeartbeatURL,
		inventoryURL: cfg.InventoryURL,
		token:        cfg.ForwardToken,
		tokenFile:    cfg.ForwardTokenFile,
		maxRetries:   retries,
	}, nil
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
		if tok := config.ResolveBearerToken(c.token, c.tokenFile); tok != "" {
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
