package esobridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/westyxdev/nexus-k8s-operator/api/v1alpha1"
	"github.com/westyxdev/nexus-k8s-operator/internal/nexusclient"
)

const certReloadCheckInterval = 30 * time.Second

// ServerConfig configures the mandatory-TLS ESO v1 WIF bridge HTTP server.
type ServerConfig struct {
	ListenAddr     string
	TLSCertPath    string
	TLSKeyPath     string
	BridgeAudience string
	WIFAudience    string
	CacheTTL       time.Duration
	RateLimitRPM   int
	RateLimitBurst int
}

type tlsCertReloader struct {
	certPath string
	keyPath  string

	mu          sync.RWMutex
	cert        *tls.Certificate
	certModTime time.Time
	keyModTime  time.Time
	lastChecked time.Time
}

func newTLSCertReloader(certPath, keyPath string) (*tlsCertReloader, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	certInfo, err := os.Stat(certPath)
	if err != nil {
		return nil, err
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		return nil, err
	}
	return &tlsCertReloader{
		certPath:    certPath,
		keyPath:     keyPath,
		cert:        &cert,
		certModTime: certInfo.ModTime(),
		keyModTime:  keyInfo.ModTime(),
		lastChecked: time.Now(),
	}, nil
}

func (r *tlsCertReloader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.Now()
	r.mu.RLock()
	current := r.cert
	needsCheck := now.Sub(r.lastChecked) >= certReloadCheckInterval
	r.mu.RUnlock()

	if !needsCheck {
		return current, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Sub(r.lastChecked) < certReloadCheckInterval {
		return r.cert, nil
	}
	r.lastChecked = now

	certInfo, certErr := os.Stat(r.certPath)
	keyInfo, keyErr := os.Stat(r.keyPath)
	if certErr != nil || keyErr != nil {
		return r.cert, nil
	}
	if certInfo.ModTime().Equal(r.certModTime) && keyInfo.ModTime().Equal(r.keyModTime) {
		return r.cert, nil
	}

	reloaded, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		// Preserve last-known-good certificate during atomic symlink swaps.
		return r.cert, nil
	}
	r.cert = &reloaded
	r.certModTime = certInfo.ModTime()
	r.keyModTime = keyInfo.ModTime()
	return r.cert, nil
}

// Server serves authenticated, fail-closed ESO v1 webhook endpoints over TLS 1.2+.
type Server struct {
	cfg            ServerConfig
	kubeClient     client.Client
	apiReader      client.Reader
	reviewer       TokenReviewer
	tokenRequester nexusclient.TokenRequester
	nexusClient    *nexusclient.Client
	cache          *CallerCache
	preAuthLimiter *CallerRateLimiter
	limiter        *CallerRateLimiter
	httpServer     *http.Server

	wifMu    sync.Mutex
	wifCreds map[string]*nexusclient.WIFCredential
}

// NewServer validates mandatory TLS certificate/key files and constructs the ESO bridge server.
func NewServer(
	cfg ServerConfig,
	kubeClient client.Client,
	reviewer TokenReviewer,
	tokenRequester nexusclient.TokenRequester,
	nexusClient *nexusclient.Client,
) (*Server, error) {
	if strings.TrimSpace(cfg.TLSCertPath) == "" || strings.TrimSpace(cfg.TLSKeyPath) == "" {
		return nil, errors.New("eso-bridge requires --bridge-tls-cert and --bridge-tls-key")
	}
	reloader, err := newTLSCertReloader(cfg.TLSCertPath, cfg.TLSKeyPath)
	if err != nil {
		return nil, fmt.Errorf("loading eso-bridge TLS keypair: %w", err)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":9443"
	}
	if cfg.BridgeAudience == "" {
		cfg.BridgeAudience = DefaultBridgeAudience
	}
	if cfg.WIFAudience == "" {
		cfg.WIFAudience = "westyx-nexus"
	}

	preAuthRPM := max(cfg.RateLimitRPM*2, 120)
	preAuthBurst := max(cfg.RateLimitBurst*2, 30)

	s := &Server{
		cfg:            cfg,
		kubeClient:     kubeClient,
		apiReader:      kubeClient,
		reviewer:       reviewer,
		tokenRequester: tokenRequester,
		nexusClient:    nexusClient,
		cache:          NewCallerCache(cfg.CacheTTL, nil),
		preAuthLimiter: NewCallerRateLimiter(preAuthRPM, preAuthBurst, nil),
		limiter:        NewCallerRateLimiter(cfg.RateLimitRPM, cfg.RateLimitBurst, nil),
		wifCreds:       map[string]*nexusclient.WIFCredential{},
	}

	s.httpServer = &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.getCertificate,
		},
	}
	return s, nil
}

// SetAPIReader sets an uncached API reader for reading opt-in apiKeySecretRef Secrets.
func (s *Server) SetAPIReader(reader client.Reader) {
	if reader != nil {
		s.apiReader = reader
	}
}

// NeedLeaderElection returns false so every pod replica serves ESO bridge traffic when HA is enabled.
func (s *Server) NeedLeaderElection() bool {
	return false
}

// Handler returns the HTTP handler for routing and testing.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/connections/{connection}/secrets", s.handleListSecrets)
	mux.HandleFunc("GET /v1/connections/{connection}/secrets/{key}", s.handleGetSecret)
	return mux
}

// Start runs the TLS server until ctx is cancelled, then shuts down gracefully.
func (s *Server) Start(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		// Certificates are served dynamically via TLSConfig.GetCertificate.
		if err := s.httpServer.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return s.httpServer.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

func (s *Server) authenticateAndAuthorize(
	w http.ResponseWriter,
	r *http.Request,
) (*CallerIdentity, *v1alpha1.NexusConnection, bool) {
	// Only failed authentications consume the per-IP failure budget, so legitimate multi-tenant
	// traffic sharing the ESO controller pod IP is never throttled together.
	ipKey := sourceIPKey(r.RemoteAddr)
	if !s.preAuthLimiter.HasCapacity(ipKey) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
		return nil, nil, false
	}

	token, ok := ExtractBearerToken(r)
	if !ok {
		s.preAuthLimiter.AllowKey(ipKey)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, nil, false
	}

	caller, err := s.reviewer.Review(r.Context(), token, []string{s.cfg.BridgeAudience})
	if err != nil || caller == nil {
		s.preAuthLimiter.AllowKey(ipKey)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, nil, false
	}

	if !s.limiter.Allow(*caller) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
		return nil, nil, false
	}

	connName := r.PathValue("connection")
	if connName == "" {
		writeNotFound(w)
		return nil, nil, false
	}

	// Strictly look up NexusConnection in the caller's authenticated namespace only.
	var conn v1alpha1.NexusConnection
	err = s.kubeClient.Get(r.Context(), types.NamespacedName{
		Namespace: caller.Namespace,
		Name:      connName,
	}, &conn)
	if err != nil {
		if apierrors.IsNotFound(err) {
			writeNotFound(w)
			return nil, nil, false
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_error"})
		return nil, nil, false
	}

	if !IsCallerAuthorized(&conn, *caller) {
		// Uniform 404 eliminates connection-existence and authorization oracles.
		writeNotFound(w)
		return nil, nil, false
	}

	return caller, &conn, true
}

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	caller, conn, ok := s.authenticateAndAuthorize(w, r)
	if !ok {
		return
	}

	syncResp, err := s.fetchSync(r.Context(), *caller, conn)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_error"})
		return
	}

	flat := make(map[string]string, len(syncResp.Secrets))
	for k, entry := range syncResp.Secrets {
		if entry.Type == "file" {
			continue // Omit file-type secrets on bulk flat KV endpoint, matching #668.
		}
		if !IsKeyAllowed(conn, k) {
			continue
		}
		flat[k] = entry.Value
	}
	writeJSON(w, http.StatusOK, flat)
}

func (s *Server) handleGetSecret(w http.ResponseWriter, r *http.Request) {
	caller, conn, ok := s.authenticateAndAuthorize(w, r)
	if !ok {
		return
	}

	key := r.PathValue("key")
	if key == "" || !IsKeyAllowed(conn, key) {
		// Uniform 404 for forbidden key and missing key.
		writeNotFound(w)
		return
	}

	syncResp, err := s.fetchSync(r.Context(), *caller, conn)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream_error"})
		return
	}

	entry, exists := syncResp.Secrets[key]
	if !exists {
		writeNotFound(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"value": entry.Value})
}

func (s *Server) fetchSync(
	ctx context.Context,
	caller CallerIdentity,
	conn *v1alpha1.NexusConnection,
) (*nexusclient.SyncResponse, error) {
	cacheKey := CacheKey{
		Namespace:      caller.Namespace,
		ServiceAccount: caller.ServiceAccount,
		Connection:     conn.Name,
		Generation:     conn.Generation,
	}
	if cached, _, fresh := s.cache.Get(cacheKey); fresh && cached != nil {
		return cached, nil
	}
	_, prevETag, _ := s.cache.Get(cacheKey)

	endpoint, err := s.nexusClient.ValidateEndpoint(conn.Spec.Endpoint)
	if err != nil {
		return nil, err
	}
	creds, err := s.resolveCredentials(ctx, conn, endpoint)
	if err != nil {
		return nil, err
	}

	res, err := s.nexusClient.Sync(ctx, endpoint, creds, prevETag)
	if err != nil {
		return nil, err
	}
	if res.NotModified {
		if cached, ok := s.cache.Touch(cacheKey, res.ETag); ok {
			return cached, nil
		}
		res, err = s.nexusClient.Sync(ctx, endpoint, creds, "")
		if err != nil {
			return nil, err
		}
	}

	s.cache.Set(cacheKey, res.ETag, res.Response)
	return res.Response, nil
}

func (s *Server) resolveCredentials(
	ctx context.Context,
	conn *v1alpha1.NexusConnection,
	endpoint string,
) (nexusclient.CredentialProvider, error) {
	hasWIF := conn.Spec.Auth.WIF != nil
	hasAPIKey := conn.Spec.Auth.APIKeySecretRef != nil
	if hasWIF == hasAPIKey {
		return nil, errors.New("connection auth must specify exactly one of wif or apiKeySecretRef")
	}

	if hasWIF {
		saName := conn.Spec.Auth.WIF.ServiceAccountRef.Name
		credKey := conn.Namespace + "|" + saName + "|" + endpoint + "|" + s.cfg.WIFAudience
		s.wifMu.Lock()
		defer s.wifMu.Unlock()
		if existing, ok := s.wifCreds[credKey]; ok {
			return existing, nil
		}
		cred := nexusclient.NewWIFCredential(nexusclient.WIFCredentialOptions{
			Endpoint:       endpoint,
			Namespace:      conn.Namespace,
			ServiceAccount: saName,
			Audience:       s.cfg.WIFAudience,
			Requester:      s.tokenRequester,
			HTTPClient:     s.nexusClient.HTTPClient(),
		})
		s.wifCreds[credKey] = cred
		return cred, nil
	}

	ref := conn.Spec.Auth.APIKeySecretRef
	var sec corev1.Secret
	if err := s.apiReader.Get(ctx, types.NamespacedName{Namespace: conn.Namespace, Name: ref.Name}, &sec); err != nil {
		return nil, err
	}
	if sec.Labels[v1alpha1.APIKeySecretTypeLabel] != v1alpha1.APIKeySecretTypeValue {
		return nil, errors.New("apiKeySecretRef missing required api-key label")
	}
	raw, ok := sec.Data[ref.Key]
	if !ok {
		return nil, errors.New("apiKeySecretRef missing key")
	}
	return nexusclient.NewAPIKeyCredential(string(raw))
}

func sourceIPKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil || host == "" {
		return remoteAddr
	}
	return host
}

func writeNotFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
