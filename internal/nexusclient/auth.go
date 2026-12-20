package nexusclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	defaultTokenRequestSeconds int64 = 600
	maxAuthResponseBytes       int64 = 1 << 20 // 1 MiB
)

// TokenRequester mints short-lived Kubernetes ServiceAccount JWTs via TokenRequest.
type TokenRequester interface {
	RequestToken(
		ctx context.Context,
		namespace string,
		serviceAccount string,
		audience string,
		expirationSeconds int64,
	) (string, error)
}

// KubeTokenRequester implements TokenRequester using a Kubernetes clientset.
type KubeTokenRequester struct {
	Clientset kubernetes.Interface
}

// RequestToken calls the Kubernetes ServiceAccount TokenRequest subresource.
func (k *KubeTokenRequester) RequestToken(
	ctx context.Context,
	namespace string,
	serviceAccount string,
	audience string,
	expirationSeconds int64,
) (string, error) {
	req := &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{
			Audiences:         []string{audience},
			ExpirationSeconds: &expirationSeconds,
		},
	}
	resp, err := k.Clientset.CoreV1().ServiceAccounts(namespace).CreateToken(
		ctx,
		serviceAccount,
		req,
		metav1.CreateOptions{},
	)
	if err != nil {
		return "", fmt.Errorf("creating ServiceAccount token: %w", err)
	}
	if resp.Status.Token == "" {
		return "", fmt.Errorf("kubernetes returned empty ServiceAccount token")
	}
	return resp.Status.Token, nil
}

// CredentialProvider attaches Nexus authentication headers to outbound requests.
type CredentialProvider interface {
	ApplyAuth(ctx context.Context, req *http.Request) error
	Invalidate()
	ExpiresAt() time.Time
}

// APIKeyCredential authenticates using a validated wxs_ Nexus API key.
type APIKeyCredential struct {
	key string
}

// NewAPIKeyCredential validates the wxs_ prefix before allowing any outbound request.
func NewAPIKeyCredential(rawKey string) (*APIKeyCredential, error) {
	trimmed := strings.TrimSpace(rawKey)
	if !strings.HasPrefix(trimmed, "wxs_") || len(trimmed) <= len("wxs_") {
		return nil, ErrInvalidAPIKey
	}
	return &APIKeyCredential{key: trimmed}, nil
}

// ApplyAuth sets the X-Nexus-API-Key header.
func (a *APIKeyCredential) ApplyAuth(_ context.Context, req *http.Request) error {
	req.Header.Set("X-Nexus-API-Key", a.key)
	return nil
}

// Invalidate is a no-op for static API keys.
func (a *APIKeyCredential) Invalidate() {
	// Static wxs_ API keys have no cached session token to invalidate.
}

// ExpiresAt returns zero time because API keys do not carry a session expiry.
func (a *APIKeyCredential) ExpiresAt() time.Time {
	return time.Time{}
}

// WIFCredentialOptions configures a keyless Kubernetes WIF credential provider.
type WIFCredentialOptions struct {
	Endpoint       string
	Namespace      string
	ServiceAccount string
	Audience       string
	Requester      TokenRequester
	HTTPClient     *http.Client
	Now            func() time.Time
}

// WIFCredential exchanges Kubernetes TokenRequest JWTs for short-lived Nexus session tokens.
type WIFCredential struct {
	opts WIFCredentialOptions

	mu        sync.Mutex
	token     string
	issuedAt  time.Time
	expiresAt time.Time
}

type tokenExchangeRequest struct {
	OIDCToken string `json:"oidc_token"`
}

type tokenExchangeResponse struct {
	SessionToken string `json:"session_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

// NewWIFCredential constructs a WIFCredential with operator-pinned audience.
func NewWIFCredential(opts WIFCredentialOptions) *WIFCredential {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &WIFCredential{opts: opts}
}

// ApplyAuth attaches a valid Nexus WIF session bearer token, refreshing at 75% TTL.
func (w *WIFCredential) ApplyAuth(ctx context.Context, req *http.Request) error {
	token, err := w.getSessionToken(ctx)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return nil
}

// Invalidate clears the cached session token so the next request performs a fresh exchange.
func (w *WIFCredential) Invalidate() {
	w.mu.Lock()
	w.token = ""
	w.issuedAt = time.Time{}
	w.expiresAt = time.Time{}
	w.mu.Unlock()
}

// ExpiresAt returns the current Nexus session expiry time, or zero if not yet exchanged.
func (w *WIFCredential) ExpiresAt() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.expiresAt
}

func (w *WIFCredential) getSessionToken(ctx context.Context) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	now := w.opts.Now()
	if w.token != "" && w.isFreshLocked(now) {
		return w.token, nil
	}

	k8sJWT, err := w.opts.Requester.RequestToken(
		ctx,
		w.opts.Namespace,
		w.opts.ServiceAccount,
		w.opts.Audience,
		defaultTokenRequestSeconds,
	)
	if err != nil {
		return "", err
	}

	sessionToken, expiresIn, err := w.exchange(ctx, k8sJWT)
	if err != nil {
		return "", err
	}

	ttl := time.Duration(expiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	w.token = sessionToken
	w.issuedAt = now
	w.expiresAt = now.Add(ttl)
	return w.token, nil
}

func (w *WIFCredential) isFreshLocked(now time.Time) bool {
	if w.expiresAt.IsZero() || !now.Before(w.expiresAt) {
		return false
	}
	// Refresh proactively once 75% of the session lifetime has elapsed.
	ttl := w.expiresAt.Sub(w.issuedAt)
	refreshAt := w.issuedAt.Add(time.Duration(float64(ttl) * 0.75))
	return now.Before(refreshAt)
}

func (w *WIFCredential) exchange(ctx context.Context, oidcToken string) (string, int64, error) {
	body, err := json.Marshal(tokenExchangeRequest{OIDCToken: oidcToken})
	if err != nil {
		return "", 0, fmt.Errorf("marshaling token-exchange request: %w", err)
	}

	exchangeURL := strings.TrimRight(w.opts.Endpoint, "/") + "/v1/auth/token-exchange"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, exchangeURL, bytes.NewReader(body))
	if err != nil {
		return "", 0, fmt.Errorf("building token-exchange request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := w.opts.HTTPClient.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("executing token-exchange request: %w", err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxAuthResponseBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return "", 0, fmt.Errorf("reading token-exchange response: %w", err)
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", 0, fmt.Errorf("%w: token-exchange HTTP %d", ErrUnauthorized, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, &HTTPStatusError{StatusCode: resp.StatusCode}
	}

	var parsed tokenExchangeResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", 0, fmt.Errorf("decoding token-exchange response: %w", err)
	}
	if parsed.SessionToken == "" {
		return "", 0, fmt.Errorf("token-exchange response missing session_token")
	}
	return parsed.SessionToken, parsed.ExpiresIn, nil
}
