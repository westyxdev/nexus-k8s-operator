package esobridge_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/westyxdev/nexus-k8s-operator/api/v1alpha1"
	"github.com/westyxdev/nexus-k8s-operator/internal/esobridge"
	"github.com/westyxdev/nexus-k8s-operator/internal/nexusclient"
)

type fakeTokenReviewer struct {
	tokens map[string]struct {
		aud      string
		identity *esobridge.CallerIdentity
	}
}

func (f *fakeTokenReviewer) Review(
	_ context.Context,
	token string,
	audiences []string,
) (*esobridge.CallerIdentity, error) {
	entry, ok := f.tokens[token]
	if !ok {
		return nil, esobridge.ErrUnauthenticated
	}
	for _, a := range audiences {
		if a == entry.aud {
			return entry.identity, nil
		}
	}
	return nil, esobridge.ErrUnauthenticated
}

type fakeWIFRequester struct{}

func (f *fakeWIFRequester) RequestToken(_ context.Context, _, _, _ string, _ int64) (string, error) {
	return "k8s-wif-jwt", nil
}

func generateSelfSignedCert(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating cert: %v", err)
	}
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshaling key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("writing cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("writing key: %v", err)
	}
	return certPath, keyPath
}

func TestNewServer_RefusesStartupWithoutTLS(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = v1alpha1.AddToScheme(scheme)
	kube := fake.NewClientBuilder().WithScheme(scheme).Build()

	_, err := esobridge.NewServer(
		esobridge.ServerConfig{},
		kube,
		&fakeTokenReviewer{},
		&fakeWIFRequester{},
		nexusclient.NewClient(nexusclient.NewTestEndpointValidator([]string{"127.0.0.1"})),
	)
	if err == nil {
		t.Fatal("expected NewServer to fail when TLS cert/key paths are missing")
	}

	_, err = esobridge.NewServer(
		esobridge.ServerConfig{TLSCertPath: "/nonexistent/tls.crt", TLSKeyPath: "/nonexistent/tls.key"},
		kube,
		&fakeTokenReviewer{},
		&fakeWIFRequester{},
		nexusclient.NewClient(nexusclient.NewTestEndpointValidator([]string{"127.0.0.1"})),
	)
	if err == nil {
		t.Fatal("expected NewServer to fail when TLS cert/key files are unreadable")
	}
}

func assertUniformBridge404s(t *testing.T, doReq func(path, token string) *httptest.ResponseRecorder) {
	t.Helper()
	expected404 := "{\"error\":\"not_found\"}\n"
	uniformCases := []struct {
		name  string
		path  string
		token string
	}{
		{name: "cross-ns list", path: "/v1/connections/payments/secrets", token: "nsa-token"},
		{name: "cross-ns single", path: "/v1/connections/payments/secrets/DB_PASS", token: "nsa-token"},
		{name: "missing conn list", path: "/v1/connections/does-not-exist/secrets", token: "reader-1-token"},
		{name: "missing conn single", path: "/v1/connections/does-not-exist/secrets/DB_PASS", token: "reader-1-token"},
		{name: "unlisted SA list", path: "/v1/connections/payments/secrets", token: "unlisted-sa-token"},
		{name: "unlisted SA single", path: "/v1/connections/payments/secrets/DB_PASS", token: "unlisted-sa-token"},
		{name: "forbidden key single", path: "/v1/connections/payments/secrets/ADMIN_KEY", token: "reader-1-token"},
		{name: "missing key single", path: "/v1/connections/payments/secrets/NO_SUCH_KEY", token: "reader-1-token"},
	}
	for _, tc := range uniformCases {
		rec := doReq(tc.path, tc.token)
		if rec.Code != http.StatusNotFound || rec.Body.String() != expected404 {
			t.Fatalf("%s: got %d %q, want 404 %q", tc.name, rec.Code, rec.Body.String(), expected404)
		}
	}
}

func TestESOBridge_SecurityInvariantsAndCaching(t *testing.T) {
	t.Parallel()

	var upstreamSyncCalls atomic.Int32
	nexusSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token-exchange":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_token": "nexus-session",
				"expires_in":    600,
			})
		case "/v1/sync":
			upstreamSyncCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"etag-1"`)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"synced_at":    "2026-12-20T10:00:00Z",
				"key_type":     "wif",
				"service_kind": "backend",
				"secrets": map[string]any{
					"DB_PASS":   map[string]any{"value": "db-secret", "version": 1, "type": "opaque", "source": "service"},
					"ADMIN_KEY": map[string]any{"value": "admin-secret", "version": 1, "type": "opaque", "source": "service"},
					"TLS_FILE":  map[string]any{"value": "cGVt", "version": 1, "type": "file", "source": "service"},
				},
			})
		}
	}))
	defer nexusSrv.Close()

	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = v1alpha1.AddToScheme(scheme)

	connNSB := &v1alpha1.NexusConnection{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns-b", Name: "payments"},
		Spec: v1alpha1.NexusConnectionSpec{
			Endpoint: nexusSrv.URL,
			Auth: v1alpha1.AuthSpec{
				WIF: &v1alpha1.WIFAuthSpec{
					ServiceAccountRef: v1alpha1.ServiceAccountRef{Name: "payments-sa"},
				},
			},
			ESOBridge: &v1alpha1.ESOBridgeSpec{
				AllowedCallers: []v1alpha1.ESOBridgeCaller{
					{ServiceAccountName: "eso-reader-1", TokenSecretName: "tok-1"},
					{ServiceAccountName: "eso-reader-2", TokenSecretName: "tok-2"},
				},
				AllowedKeys: []string{"DB_PASS", "TLS_FILE"},
			},
		},
	}

	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(connNSB).Build()
	certPath, keyPath := generateSelfSignedCert(t)

	reviewer := &fakeTokenReviewer{
		tokens: map[string]struct {
			aud      string
			identity *esobridge.CallerIdentity
		}{
			"wrong-aud-token": {
				aud:      "https://kubernetes.default.svc",
				identity: &esobridge.CallerIdentity{Namespace: "ns-b", ServiceAccount: "eso-reader-1"},
			},
			"nsa-token": {
				aud:      esobridge.DefaultBridgeAudience,
				identity: &esobridge.CallerIdentity{Namespace: "ns-a", ServiceAccount: "eso-reader-1"},
			},
			"unlisted-sa-token": {
				aud:      esobridge.DefaultBridgeAudience,
				identity: &esobridge.CallerIdentity{Namespace: "ns-b", ServiceAccount: "intruder-sa"},
			},
			"reader-1-token": {
				aud:      esobridge.DefaultBridgeAudience,
				identity: &esobridge.CallerIdentity{Namespace: "ns-b", ServiceAccount: "eso-reader-1"},
			},
			"reader-2-token": {
				aud:      esobridge.DefaultBridgeAudience,
				identity: &esobridge.CallerIdentity{Namespace: "ns-b", ServiceAccount: "eso-reader-2"},
			},
		},
	}

	srv, err := esobridge.NewServer(
		esobridge.ServerConfig{
			TLSCertPath:    certPath,
			TLSKeyPath:     keyPath,
			BridgeAudience: esobridge.DefaultBridgeAudience,
			WIFAudience:    "westyx-nexus",
			CacheTTL:       1 * time.Minute,
			RateLimitRPM:   60,
			RateLimitBurst: 20,
		},
		kube,
		reviewer,
		&fakeWIFRequester{},
		nexusclient.NewClient(nexusclient.NewTestEndpointValidator([]string{"127.0.0.1"})),
	)
	if err != nil {
		t.Fatalf("NewServer err = %v", err)
	}
	handler := srv.Handler()

	doReq := func(path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Wrong audience rejected with 401.
	if rec := doReq("/v1/connections/payments/secrets", "wrong-aud-token"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong audience status = %d, want 401", rec.Code)
	}

	// 2. Cross-namespace, missing connection, unlisted SA, forbidden key, and missing key all return uniform 404.
	assertUniformBridge404s(t, doReq)

	// 3. Authorized list endpoint: omits type=="file" AND filters by allowedKeys (ADMIN_KEY excluded).
	listRec := doReq("/v1/connections/payments/secrets", "reader-1-token")
	if listRec.Code != http.StatusOK {
		t.Fatalf("list status = %d, want 200", listRec.Code)
	}
	var flat map[string]string
	if err := json.Unmarshal(listRec.Body.Bytes(), &flat); err != nil {
		t.Fatalf("decoding list response: %v", err)
	}
	if len(flat) != 1 || flat["DB_PASS"] != "db-secret" {
		t.Fatalf("unexpected flat list response: %+v", flat)
	}

	// 4. Single-key endpoint serves allowed plain and file secrets (cached for reader-1).
	callsBefore := upstreamSyncCalls.Load()
	singleRec := doReq("/v1/connections/payments/secrets/TLS_FILE", "reader-1-token")
	if singleRec.Code != http.StatusOK {
		t.Fatalf("single file secret status = %d, want 200", singleRec.Code)
	}
	if upstreamSyncCalls.Load() != callsBefore {
		t.Fatalf("expected reader-1 cache hit, but upstream was called again")
	}

	// 5. Cache isolation: reader-2 MUST NOT reuse reader-1's cache entry.
	r2Rec := doReq("/v1/connections/payments/secrets/DB_PASS", "reader-2-token")
	if r2Rec.Code != http.StatusOK {
		t.Fatalf("reader-2 single secret status = %d, want 200", r2Rec.Code)
	}
	if upstreamSyncCalls.Load() != callsBefore+1 {
		t.Fatalf("expected separate upstream fetch for reader-2 (caller-scoped cache isolation)")
	}
}

func TestESOBridge_RateLimit429(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = v1alpha1.AddToScheme(scheme)
	kube := fake.NewClientBuilder().WithScheme(scheme).Build()
	certPath, keyPath := generateSelfSignedCert(t)

	reviewer := &fakeTokenReviewer{
		tokens: map[string]struct {
			aud      string
			identity *esobridge.CallerIdentity
		}{
			"tok": {
				aud:      esobridge.DefaultBridgeAudience,
				identity: &esobridge.CallerIdentity{Namespace: "ns-a", ServiceAccount: "sa-a"},
			},
		},
	}

	srv, err := esobridge.NewServer(
		esobridge.ServerConfig{
			TLSCertPath:    certPath,
			TLSKeyPath:     keyPath,
			RateLimitRPM:   60,
			RateLimitBurst: 2,
		},
		kube,
		reviewer,
		&fakeWIFRequester{},
		nexusclient.NewClient(nexusclient.NewTestEndpointValidator([]string{"127.0.0.1"})),
	)
	if err != nil {
		t.Fatalf("NewServer err = %v", err)
	}
	handler := srv.Handler()

	var got429 bool
	for range 5 {
		req := httptest.NewRequest(http.MethodGet, "/v1/connections/missing/secrets", nil)
		req.Header.Set("Authorization", "Bearer tok")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected HTTP 429 rate_limited after exceeding per-caller burst")
	}
}
