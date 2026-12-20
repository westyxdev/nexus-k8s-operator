package nexusclient_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/westyxdev/nexus-k8s-operator/internal/nexusclient"
)

type fakeTokenRequester struct {
	mu            sync.Mutex
	calls         int
	lastNamespace string
	lastSA        string
	lastAudience  string
	lastExp       int64
	token         string
	err           error
}

func (f *fakeTokenRequester) RequestToken(
	_ context.Context,
	namespace string,
	serviceAccount string,
	audience string,
	expirationSeconds int64,
) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastNamespace = namespace
	f.lastSA = serviceAccount
	f.lastAudience = audience
	f.lastExp = expirationSeconds
	if f.err != nil {
		return "", f.err
	}
	return fmt.Sprintf("%s-%d", f.token, f.calls), nil
}

func TestEndpointValidator(t *testing.T) {
	t.Parallel()

	v := nexusclient.NewEndpointValidator([]string{"*.westyx.dev", "nexus.internal.example"})

	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{name: "valid wildcard subdomain", url: "https://svc-a.westyx.dev", wantErr: false},
		{name: "valid trailing slash stripped", url: "https://svc-a.westyx.dev/", wantErr: false},
		{name: "valid exact host", url: "https://nexus.internal.example", wantErr: false},
		{name: "reject http scheme", url: "http://svc-a.westyx.dev", wantErr: true},
		{name: "reject lookalike suffix", url: "https://evilwestyx.dev", wantErr: true},
		{name: "reject bare apex when wildcard only", url: "https://westyx.dev", wantErr: true},
		{name: "reject unlisted host", url: "https://evil.example.com", wantErr: true},
		{name: "reject userinfo", url: "https://user:pass@svc-a.westyx.dev", wantErr: true},
		{name: "reject query", url: "https://svc-a.westyx.dev?foo=bar", wantErr: true},
		{name: "reject unlisted self-hosted domain unless opted in", url: "https://svc-a.nexus.example.com", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := v.Validate(tt.url)
			if tt.wantErr {
				if !errors.Is(err, nexusclient.ErrEndpointNotAllowed) {
					t.Fatalf("Validate(%q) err = %v, want ErrEndpointNotAllowed", tt.url, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate(%q) unexpected err: %v", tt.url, err)
			}
			if strings.HasSuffix(got, "/") {
				t.Fatalf("Validate(%q) = %q, should strip trailing slash", tt.url, got)
			}
		})
	}
}

func TestNewAPIKeyCredential_RequiresPrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		key     string
		wantErr bool
	}{
		{name: "valid wxs key", key: "wxs_abc123", wantErr: false},
		{name: "reject wxp key", key: "wxp_abc123", wantErr: true},
		{name: "reject prefix only", key: "wxs_", wantErr: true},
		{name: "reject arbitrary string", key: "secret-value", wantErr: true},
		{name: "reject empty", key: "", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := nexusclient.NewAPIKeyCredential(tt.key)
			if tt.wantErr && !errors.Is(err, nexusclient.ErrInvalidAPIKey) {
				t.Fatalf("NewAPIKeyCredential(%q) err = %v, want ErrInvalidAPIKey", tt.key, err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("NewAPIKeyCredential(%q) unexpected err: %v", tt.key, err)
			}
		})
	}
}

func TestDecodeSecretValueAndFormatConfigValue(t *testing.T) {
	t.Parallel()

	rawBin := []byte{0x00, 0x01, 0xfe, 0xff, 'O', 'K'}
	b64 := base64.StdEncoding.EncodeToString(rawBin)

	got, err := nexusclient.DecodeSecretValue(nexusclient.SyncSecretEntry{
		Value:    b64,
		Type:     "file",
		Metadata: &nexusclient.SyncSecretMetadata{Encoding: "base64", Filename: "cert.der"},
	}, true)
	if err != nil {
		t.Fatalf("DecodeSecretValue(base64 file) err = %v", err)
	}
	if string(got) != string(rawBin) {
		t.Fatalf("DecodeSecretValue(base64 file) = %x, want %x", got, rawBin)
	}

	// When decodeBase64Files is false, preserve base64 text verbatim.
	gotRaw, err := nexusclient.DecodeSecretValue(nexusclient.SyncSecretEntry{
		Value:    b64,
		Type:     "file",
		Metadata: &nexusclient.SyncSecretMetadata{Encoding: "base64"},
	}, false)
	if err != nil {
		t.Fatalf("DecodeSecretValue(decode=false) err = %v", err)
	}
	if string(gotRaw) != b64 {
		t.Fatalf("DecodeSecretValue(decode=false) = %q, want %q", gotRaw, b64)
	}

	cfgTests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "string unquoted", raw: `"hello"`, want: "hello"},
		{name: "large integer lossless", raw: `9007199254740993123`, want: "9007199254740993123"},
		{name: "boolean", raw: `true`, want: "true"},
		{name: "object compacted", raw: `{ "a" : 1 , "b" : [2, 3] }`, want: `{"a":1,"b":[2,3]}`},
		{name: "null", raw: `null`, want: ""},
	}
	for _, tt := range cfgTests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			formatted, err := nexusclient.FormatConfigValue(json.RawMessage(tt.raw))
			if err != nil {
				t.Fatalf("FormatConfigValue(%s) err = %v", tt.raw, err)
			}
			if formatted != tt.want {
				t.Fatalf("FormatConfigValue(%s) = %q, want %q", tt.raw, formatted, tt.want)
			}
		})
	}
}

func TestClient_CheckRedirectNeverForwardsCredentials(t *testing.T) {
	t.Parallel()

	var leakedHeader atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Nexus-API-Key") != "" || r.Header.Get("Authorization") != "" {
			leakedHeader.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	client := nexusclient.NewClient(nexusclient.NewTestEndpointValidator([]string{"127.0.0.1"}))
	creds, err := nexusclient.NewAPIKeyCredential("wxs_super_secret")
	if err != nil {
		t.Fatalf("NewAPIKeyCredential err = %v", err)
	}

	_, err = client.Sync(context.Background(), redirector.URL, creds, "")
	var statusErr *nexusclient.HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusFound {
		t.Fatalf("Sync on redirect err = %v, want HTTPStatusError(302)", err)
	}
	if leakedHeader.Load() {
		t.Fatalf("credentials were forwarded across HTTP redirect")
	}
}

func newWIFSyncTestServer(exchangeCount, syncCount *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token-exchange":
			handleTestTokenExchange(w, r, exchangeCount)
		case "/v1/sync":
			handleTestSync(w, r, syncCount)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func handleTestTokenExchange(w http.ResponseWriter, r *http.Request, exchangeCount *atomic.Int32) {
	n := exchangeCount.Add(1)
	var body struct {
		OIDCToken string `json:"oidc_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.OIDCToken == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"session_token": fmt.Sprintf("sess-%d", n),
		"expires_in":    100,
	})
}

func handleTestSync(w http.ResponseWriter, r *http.Request, syncCount *atomic.Int32) {
	syncCount.Add(1)
	if r.Header.Get("Authorization") == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Header.Get("If-None-Match") == `"etag-v1"` {
		w.Header().Set("ETag", `"etag-v1"`)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", `"etag-v1"`)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"synced_at":    "2026-12-20T10:00:00Z",
		"key_type":     "wif",
		"service_kind": "backend",
		"secrets": map[string]any{
			"DB_PASS": map[string]any{
				"value":   "s3cr3t",
				"version": 1,
				"type":    "opaque",
				"source":  "service",
			},
		},
	})
}

func TestClient_WIFTokenExchangeRefreshAndETag304(t *testing.T) {
	t.Parallel()

	var exchangeCount atomic.Int32
	var syncCount atomic.Int32

	srv := newWIFSyncTestServer(&exchangeCount, &syncCount)
	defer srv.Close()

	client := nexusclient.NewClient(nexusclient.NewTestEndpointValidator([]string{"127.0.0.1"}))
	requester := &fakeTokenRequester{token: "k8s-jwt"}

	currentTime := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	nowFn := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return currentTime
	}

	creds := nexusclient.NewWIFCredential(nexusclient.WIFCredentialOptions{
		Endpoint:       srv.URL,
		Namespace:      "payments",
		ServiceAccount: "api-sa",
		Audience:       "westyx-nexus",
		Requester:      requester,
		HTTPClient:     client.HTTPClient(),
		Now:            nowFn,
	})

	// First sync: exchanges token using operator-pinned audience.
	res, err := client.Sync(context.Background(), srv.URL, creds, "")
	if err != nil {
		t.Fatalf("first Sync err = %v", err)
	}
	if res.NotModified || res.ETag != `"etag-v1"` || res.Response.Secrets["DB_PASS"].Value != "s3cr3t" {
		t.Fatalf("unexpected first Sync result: %+v", res)
	}
	if requester.lastAudience != "westyx-nexus" || requester.lastNamespace != "payments" || requester.lastSA != "api-sa" {
		t.Fatalf("unexpected TokenRequest args: ns=%q sa=%q aud=%q", requester.lastNamespace, requester.lastSA, requester.lastAudience)
	}

	// Second sync at 50% TTL: reuses cached session token and gets 304 Not Modified.
	timeMu.Lock()
	currentTime = currentTime.Add(50 * time.Second)
	timeMu.Unlock()

	res304, err := client.Sync(context.Background(), srv.URL, creds, res.ETag)
	if err != nil {
		t.Fatalf("second Sync err = %v", err)
	}
	if !res304.NotModified {
		t.Fatalf("expected 304 NotModified")
	}
	if exchangeCount.Load() != 1 {
		t.Fatalf("exchangeCount = %d, want 1 (cached)", exchangeCount.Load())
	}

	// Third sync at 80% TTL: proactively refreshes session token.
	timeMu.Lock()
	currentTime = currentTime.Add(30 * time.Second)
	timeMu.Unlock()

	if _, err := client.Sync(context.Background(), srv.URL, creds, res.ETag); err != nil {
		t.Fatalf("third Sync err = %v", err)
	}
	if exchangeCount.Load() != 2 {
		t.Fatalf("exchangeCount = %d, want 2 after 75%% TTL refresh", exchangeCount.Load())
	}
}

func TestClient_ErrorNeverLeaksBodySecrets(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"detail":"SUPER_SECRET_LEAK_TOKEN"}`))
	}))
	defer srv.Close()

	client := nexusclient.NewClient(nexusclient.NewTestEndpointValidator([]string{"127.0.0.1"}))
	creds, _ := nexusclient.NewAPIKeyCredential("wxs_test_key")
	_, err := client.Sync(context.Background(), srv.URL, creds, "")
	if err == nil {
		t.Fatal("expected error on HTTP 500")
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_LEAK_TOKEN") {
		t.Fatalf("error message leaked upstream response body: %v", err)
	}
}

func TestClient_RunStream_ReconnectsOnAuthExpiring(t *testing.T) {
	t.Parallel()

	var connections atomic.Int32
	var eventsReceived atomic.Int32

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token-exchange":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_token": fmt.Sprintf("stream-sess-%d", connections.Load()+1),
				"expires_in":    600,
			})
		case "/v1/stream":
			n := connections.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			if n == 1 {
				_, _ = fmt.Fprint(w, ": ping\n\nevent: secret.updated\ndata: {\"type\":\"secret.updated\",\"resource_key\":\"DB_PASS\"}\n\nevent: auth_expiring\ndata: {\"type\":\"auth_expiring\"}\n\n")
				flusher.Flush()
				return
			}
			_, _ = fmt.Fprint(w, "event: resync\ndata: {\"type\":\"resync\"}\n\n")
			flusher.Flush()
			<-r.Context().Done()
		}
	}))
	defer srv.Close()

	client := nexusclient.NewClient(nexusclient.NewTestEndpointValidator([]string{"127.0.0.1"}))
	requester := &fakeTokenRequester{token: "k8s-jwt"}
	creds := nexusclient.NewWIFCredential(nexusclient.WIFCredentialOptions{
		Endpoint:       srv.URL,
		Namespace:      "default",
		ServiceAccount: "app",
		Audience:       "westyx-nexus",
		Requester:      requester,
		HTTPClient:     client.HTTPClient(),
	})

	err := client.RunStream(ctx, srv.URL, creds, nexusclient.StreamHandlers{
		OnEvent: func(ev nexusclient.StreamEvent) {
			if eventsReceived.Add(1) >= 2 {
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunStream err = %v, want context.Canceled", err)
	}
	if connections.Load() < 2 {
		t.Fatalf("connections = %d, want >= 2 after auth_expiring reconnect", connections.Load())
	}
}
