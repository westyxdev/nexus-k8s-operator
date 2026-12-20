package nexusclient

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	maxSyncResponseBytes int64 = 16 << 20 // 16 MiB
	defaultHTTPTimeout         = 30 * time.Second
)

// Client performs hardened HTTP/WIF/SSE requests against allowed Nexus endpoints.
type Client struct {
	validator    *EndpointValidator
	httpClient   *http.Client
	streamClient *http.Client
}

// NewClient creates a hardened Nexus client that never follows HTTP redirects.
func NewClient(validator *EndpointValidator) *Client {
	return &Client{
		validator:    validator,
		httpClient:   newHardenedHTTPClient(defaultHTTPTimeout),
		streamClient: newHardenedHTTPClient(0),
	}
}

// NewClientWithTransport creates a Nexus client with a custom transport (for TLS test servers)
// while still enforcing the no-redirect CheckRedirect guard.
func NewClientWithTransport(validator *EndpointValidator, transport http.RoundTripper) *Client {
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Client{
		validator: validator,
		httpClient: &http.Client{
			Timeout:       defaultHTTPTimeout,
			Transport:     transport,
			CheckRedirect: noRedirect,
		},
		streamClient: &http.Client{
			Transport:     transport,
			CheckRedirect: noRedirect,
		},
	}
}

// HTTPClient returns the underlying redirect-disabled HTTP client (used by WIF token exchange).
func (c *Client) HTTPClient() *http.Client {
	return c.httpClient
}

// ValidateEndpoint validates and normalizes a Nexus endpoint against the configured allowlist.
func (c *Client) ValidateEndpoint(rawEndpoint string) (string, error) {
	return c.validator.Validate(rawEndpoint)
}

func newHardenedHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		// Never forward X-Nexus-API-Key or Authorization headers across HTTP redirects.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Sync executes GET /v1/sync with optional ETag conditional request and single 401 retry.
func (c *Client) Sync(
	ctx context.Context,
	rawEndpoint string,
	creds CredentialProvider,
	etag string,
) (*SyncResult, error) {
	endpoint, err := c.validator.Validate(rawEndpoint)
	if err != nil {
		return nil, err
	}

	res, status, err := c.syncOnce(ctx, endpoint, creds, etag)
	if err != nil && status == http.StatusUnauthorized {
		creds.Invalidate()
		res, _, err = c.syncOnce(ctx, endpoint, creds, etag)
	}
	return res, err
}

func (c *Client) syncOnce(
	ctx context.Context,
	endpoint string,
	creds CredentialProvider,
	etag string,
) (*SyncResult, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/v1/sync", nil)
	if err != nil {
		return nil, 0, fmt.Errorf("building sync request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if err := creds.ApplyAuth(ctx, req); err != nil {
		return nil, 0, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("executing sync request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return &SyncResult{
			NotModified: true,
			ETag:        resp.Header.Get("ETag"),
		}, resp.StatusCode, nil
	}

	if resp.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, resp.StatusCode, ErrUnauthorized
	}

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, resp.StatusCode, &HTTPStatusError{StatusCode: resp.StatusCode}
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSyncResponseBytes))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading sync response: %w", err)
	}

	var parsed SyncResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("decoding sync response: %w", err)
	}

	return &SyncResult{
		NotModified: false,
		ETag:        resp.Header.Get("ETag"),
		Response:    &parsed,
	}, resp.StatusCode, nil
}
