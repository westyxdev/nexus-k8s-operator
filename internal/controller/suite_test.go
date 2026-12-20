package controller_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/westyxdev/nexus-k8s-operator/api/v1alpha1"
	"github.com/westyxdev/nexus-k8s-operator/internal/controller"
	"github.com/westyxdev/nexus-k8s-operator/internal/nexusclient"
)

var (
	testEnv    *envtest.Environment
	testClient client.Client
	testScheme *runtime.Scheme
)

func TestMain(m *testing.M) {
	testScheme = runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(testScheme); err != nil {
		panic(err)
	}
	if err := v1alpha1.AddToScheme(testScheme); err != nil {
		panic(err)
	}

	testEnv = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}

	cfg, err := testEnv.Start()
	if err != nil {
		panic(fmt.Sprintf("starting envtest: %v (set KUBEBUILDER_ASSETS via setup-envtest)", err))
	}

	testClient, err = client.New(cfg, client.Options{Scheme: testScheme})
	if err != nil {
		_ = testEnv.Stop()
		panic(err)
	}

	code := m.Run()
	_ = testEnv.Stop()
	os.Exit(code)
}

type stubTokenRequester struct {
	mu           sync.Mutex
	calls        int
	lastNS       string
	lastSA       string
	lastAudience string
	lastExp      int64
}

func (s *stubTokenRequester) RequestToken(
	_ context.Context,
	namespace string,
	serviceAccount string,
	audience string,
	expirationSeconds int64,
) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.lastNS = namespace
	s.lastSA = serviceAccount
	s.lastAudience = audience
	s.lastExp = expirationSeconds
	return fmt.Sprintf("minted-jwt-%d", s.calls), nil
}

func createTestNamespace(t *testing.T, prefix string) string {
	t.Helper()
	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: prefix + "-",
		},
	}
	if err := testClient.Create(context.Background(), ns); err != nil {
		t.Fatalf("creating namespace: %v", err)
	}
	return ns.Name
}

func mustCreate(t *testing.T, obj client.Object) {
	t.Helper()
	if err := testClient.Create(context.Background(), obj); err != nil {
		t.Fatalf("creating %T %s: %v", obj, obj.GetName(), err)
	}
}

func mustGet(t *testing.T, key types.NamespacedName, obj client.Object) {
	t.Helper()
	if err := testClient.Get(context.Background(), key, obj); err != nil {
		t.Fatalf("getting %T %s: %v", obj, key, err)
	}
}

func mustReconcile(t *testing.T, r *controller.NexusSecretReconciler, req ctrl.Request) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), req); err != nil {
		t.Fatalf("Reconcile(%s) err = %v", req.NamespacedName, err)
	}
}

func assertReadyFalse(t *testing.T, key types.NamespacedName, wantReason string) {
	t.Helper()
	var nsec v1alpha1.NexusSecret
	mustGet(t, key, &nsec)
	cond := meta.FindStatusCondition(nsec.Status.Conditions, v1alpha1.ConditionReady)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != wantReason {
		t.Fatalf("expected Ready=False (%s), got %+v", wantReason, cond)
	}
}

func newLifecycleTestServer(failUpstream *atomic.Bool, payloadVersion *atomic.Int32, b64File string) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/token-exchange" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"session_token": "wif-session-1", "expires_in": 600})
			return
		}
		if r.URL.Path != "/v1/sync" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if failUpstream.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		v := payloadVersion.Load()
		etag := fmt.Sprintf(`"v%d"`, v)
		if r.Header.Get("If-None-Match") == etag {
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", etag)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"synced_at":    "2026-12-20T10:00:00Z",
			"key_type":     "wif",
			"service_kind": "backend",
			"secrets": map[string]any{
				"DB_PASS": map[string]any{"value": fmt.Sprintf("pass-v%d", v), "version": v, "type": "opaque", "source": "service"},
				"TLS_CERT": map[string]any{
					"value":    b64File,
					"version":  1,
					"type":     "file",
					"source":   "service",
					"metadata": map[string]any{"encoding": "base64", "filename": "tls.crt"},
				},
			},
			"configs": map[string]any{
				"LOG_LEVEL": map[string]any{"value": "info", "source": "service"},
				"MAX_CONN":  map[string]any{"value": 9007199254740993123, "source": "service"},
			},
		})
	}))
}

func TestNexusSecretReconciler_FullLifecycleRolloutAndFailSafe(t *testing.T) {
	ns := createTestNamespace(t, "nsec-life")

	var failUpstream atomic.Bool
	var payloadVersion atomic.Int32
	payloadVersion.Store(1)

	rawFile := []byte("-----BEGIN CERT-----\nABC\n-----END CERT-----\n")
	b64File := base64.StdEncoding.EncodeToString(rawFile)

	srv := newLifecycleTestServer(&failUpstream, &payloadVersion, b64File)
	defer srv.Close()

	mustCreate(t, &v1alpha1.NexusConnection{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "shared-conn"},
		Spec: v1alpha1.NexusConnectionSpec{
			Endpoint: srv.URL,
			Auth:     v1alpha1.AuthSpec{WIF: &v1alpha1.WIFAuthSpec{ServiceAccountRef: v1alpha1.ServiceAccountRef{Name: "app-sa"}}},
		},
	})

	replicas := int32(1)
	mustCreate(t, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "api-deploy"},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "nginx:1.27"}}},
			},
		},
	})

	sseFalse := false
	mustCreate(t, &v1alpha1.NexusSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "app-sync"},
		Spec: v1alpha1.NexusSecretSpec{
			ConnectionRef:   &v1alpha1.ConnectionRef{Name: "shared-conn"},
			SSEEnabled:      &sseFalse,
			TargetSecret:    &v1alpha1.TargetSecretSpec{Name: "app-secrets"},
			TargetConfigMap: &v1alpha1.TargetConfigMapSpec{Name: "app-config"},
			Rollout: &v1alpha1.RolloutSpec{
				Enabled:   true,
				Workloads: []v1alpha1.RolloutWorkloadRef{{Kind: "Deployment", Name: "api-deploy"}},
			},
		},
	})

	requester := &stubTokenRequester{}
	reconciler := &controller.NexusSecretReconciler{
		Client:         testClient,
		Scheme:         testScheme,
		Recorder:       record.NewFakeRecorder(16),
		NexusClient:    nexusclient.NewClientWithTransport(nexusclient.NewEndpointValidator([]string{"127.0.0.1"}), srv.Client().Transport),
		TokenRequester: requester,
		WIFAudience:    "westyx-nexus",
		AllowRollout:   true,
	}

	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "app-sync"}}
	mustReconcile(t, reconciler, req)

	var targetSec corev1.Secret
	mustGet(t, types.NamespacedName{Namespace: ns, Name: "app-secrets"}, &targetSec)
	if string(targetSec.Data["DB_PASS"]) != "pass-v1" || string(targetSec.Data["TLS_CERT"]) != string(rawFile) {
		t.Fatalf("unexpected Secret data after first sync")
	}
	if requester.lastAudience != "westyx-nexus" {
		t.Fatalf("WIF audience = %q, want westyx-nexus", requester.lastAudience)
	}

	var targetCM corev1.ConfigMap
	mustGet(t, types.NamespacedName{Namespace: ns, Name: "app-config"}, &targetCM)
	if targetCM.Data["LOG_LEVEL"] != "info" || targetCM.Data["MAX_CONN"] != "9007199254740993123" {
		t.Fatalf("unexpected ConfigMap data: %+v", targetCM.Data)
	}

	var depAfterFirst appsv1.Deployment
	mustGet(t, types.NamespacedName{Namespace: ns, Name: "api-deploy"}, &depAfterFirst)
	firstHash := depAfterFirst.Spec.Template.Annotations[v1alpha1.SyncHashAnnotation]
	if firstHash == "" {
		t.Fatalf("expected non-empty sync-hash annotation on Deployment")
	}

	// Second reconcile (304): NO Deployment patch.
	mustReconcile(t, reconciler, req)
	var depAfterSecond appsv1.Deployment
	mustGet(t, types.NamespacedName{Namespace: ns, Name: "api-deploy"}, &depAfterSecond)
	if depAfterSecond.ResourceVersion != depAfterFirst.ResourceVersion {
		t.Fatalf("Deployment patched when content hash did not change")
	}

	// Third reconcile with updated secret value: Deployment hash updates.
	payloadVersion.Store(2)
	mustReconcile(t, reconciler, req)
	var depAfterThird appsv1.Deployment
	mustGet(t, types.NamespacedName{Namespace: ns, Name: "api-deploy"}, &depAfterThird)
	if depAfterThird.Spec.Template.Annotations[v1alpha1.SyncHashAnnotation] == firstHash {
		t.Fatalf("expected sync-hash to change after secret update")
	}

	// Fourth reconcile with upstream 503: fail-safe preserves existing Secret & sets Ready=False.
	failUpstream.Store(true)
	mustReconcile(t, reconciler, req)
	var secAfterFail corev1.Secret
	mustGet(t, types.NamespacedName{Namespace: ns, Name: "app-secrets"}, &secAfterFail)
	if string(secAfterFail.Data["DB_PASS"]) != "pass-v2" {
		t.Fatalf("target Secret mutated on 503: got %q, want pass-v2", secAfterFail.Data["DB_PASS"])
	}
	assertReadyFalse(t, req.NamespacedName, v1alpha1.ReasonSyncError)
}

func TestNexusSecretReconciler_TargetOwnershipConflictAndSecurityGuards(t *testing.T) {
	ns := createTestNamespace(t, "nsec-sec")

	var outboundCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outboundCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"synced_at":    "2026-12-20T10:00:00Z",
			"key_type":     "sk",
			"service_kind": "backend",
			"secrets":      map[string]any{"K": map[string]any{"value": "new-val", "version": 1, "type": "opaque", "source": "service"}},
		})
	}))
	defer srv.Close()

	mustCreate(t, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "existing-tls"},
		Data:       map[string][]byte{"tls.key": []byte("precious-key")},
	})
	mustCreate(t, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      "nexus-apikey",
			Labels:    map[string]string{v1alpha1.APIKeySecretTypeLabel: v1alpha1.APIKeySecretTypeValue},
		},
		Data: map[string][]byte{"api-key": []byte("wxs_valid_123")},
	})

	sseFalse := false
	mustCreate(t, &v1alpha1.NexusSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "conflict-sync"},
		Spec: v1alpha1.NexusSecretSpec{
			Endpoint:     srv.URL,
			Auth:         &v1alpha1.AuthSpec{APIKeySecretRef: &v1alpha1.APIKeySecretRef{Name: "nexus-apikey", Key: "api-key"}},
			SSEEnabled:   &sseFalse,
			TargetSecret: &v1alpha1.TargetSecretSpec{Name: "existing-tls"},
		},
	})

	reconciler := &controller.NexusSecretReconciler{
		Client:      testClient,
		Scheme:      testScheme,
		Recorder:    record.NewFakeRecorder(16),
		NexusClient: nexusclient.NewClientWithTransport(nexusclient.NewEndpointValidator([]string{"127.0.0.1"}), srv.Client().Transport),
	}

	conflictKey := types.NamespacedName{Namespace: ns, Name: "conflict-sync"}
	mustReconcile(t, reconciler, ctrl.Request{NamespacedName: conflictKey})
	var checkForeign corev1.Secret
	mustGet(t, types.NamespacedName{Namespace: ns, Name: "existing-tls"}, &checkForeign)
	if string(checkForeign.Data["tls.key"]) != "precious-key" {
		t.Fatalf("foreign Secret was overwritten!")
	}
	assertReadyFalse(t, conflictKey, v1alpha1.ReasonTargetOwnershipConflict)

	// Unlabeled API key Secret MUST be rejected BEFORE any outbound HTTP request.
	outboundCalls.Store(0)
	mustCreate(t, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "unlabeled-key"},
		Data:       map[string][]byte{"api-key": []byte("wxs_should_not_send")},
	})
	mustCreate(t, &v1alpha1.NexusSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "unlabeled-sync"},
		Spec: v1alpha1.NexusSecretSpec{
			Endpoint:     srv.URL,
			Auth:         &v1alpha1.AuthSpec{APIKeySecretRef: &v1alpha1.APIKeySecretRef{Name: "unlabeled-key", Key: "api-key"}},
			SSEEnabled:   &sseFalse,
			TargetSecret: &v1alpha1.TargetSecretSpec{Name: "never-created"},
		},
	})
	mustReconcile(t, reconciler, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "unlabeled-sync"}})
	if outboundCalls.Load() != 0 {
		t.Fatalf("outbound HTTP call made despite missing api-key label")
	}

	// Disallowed endpoint host rejected BEFORE any outbound HTTP request.
	strictReconciler := &controller.NexusSecretReconciler{
		Client:      testClient,
		Scheme:      testScheme,
		Recorder:    record.NewFakeRecorder(16),
		NexusClient: nexusclient.NewClient(nexusclient.NewEndpointValidator([]string{"*.westyx.dev"})),
	}
	badHostKey := types.NamespacedName{Namespace: ns, Name: "bad-host-sync"}
	mustCreate(t, &v1alpha1.NexusSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "bad-host-sync"},
		Spec: v1alpha1.NexusSecretSpec{
			Endpoint:     "https://evil.example.com",
			Auth:         &v1alpha1.AuthSpec{APIKeySecretRef: &v1alpha1.APIKeySecretRef{Name: "nexus-apikey", Key: "api-key"}},
			SSEEnabled:   &sseFalse,
			TargetSecret: &v1alpha1.TargetSecretSpec{Name: "never-created-2"},
		},
	})
	mustReconcile(t, strictReconciler, ctrl.Request{NamespacedName: badHostKey})
	assertReadyFalse(t, badHostKey, v1alpha1.ReasonEndpointNotAllowed)

	// Reserved kubernetes.io/* annotation on targetSecret MUST be rejected.
	reservedKey := types.NamespacedName{Namespace: ns, Name: "reserved-annot-sync"}
	mustCreate(t, &v1alpha1.NexusSecret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "reserved-annot-sync"},
		Spec: v1alpha1.NexusSecretSpec{
			Endpoint:   srv.URL,
			Auth:       &v1alpha1.AuthSpec{APIKeySecretRef: &v1alpha1.APIKeySecretRef{Name: "nexus-apikey", Key: "api-key"}},
			SSEEnabled: &sseFalse,
			TargetSecret: &v1alpha1.TargetSecretSpec{
				Name:        "sa-token-attempt",
				Annotations: map[string]string{"kubernetes.io/service-account.name": "default"},
			},
		},
	})
	mustReconcile(t, reconciler, ctrl.Request{NamespacedName: reservedKey})
	assertReadyFalse(t, reservedKey, v1alpha1.ReasonInvalidConfig)
}

func TestNexusConnectionReconciler_MintsAndRotatesESOBridgeToken(t *testing.T) {
	ctx := context.Background()
	ns := createTestNamespace(t, "nconn-eso")

	conn := &v1alpha1.NexusConnection{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "prod-conn"},
		Spec: v1alpha1.NexusConnectionSpec{
			Endpoint: "https://payments.westyx.dev",
			Auth: v1alpha1.AuthSpec{
				WIF: &v1alpha1.WIFAuthSpec{
					ServiceAccountRef: v1alpha1.ServiceAccountRef{Name: "payments-sa"},
				},
			},
			ESOBridge: &v1alpha1.ESOBridgeSpec{
				AllowedCallers: []v1alpha1.ESOBridgeCaller{
					{
						ServiceAccountName: "eso-sa",
						TokenSecretName:    "eso-bridge-token",
					},
				},
				AllowedKeys: []string{"DB_PASS"},
			},
		},
	}
	if err := testClient.Create(ctx, conn); err != nil {
		t.Fatalf("creating NexusConnection: %v", err)
	}

	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	requester := &stubTokenRequester{}
	reconciler := &controller.NexusConnectionReconciler{
		Client:         testClient,
		Scheme:         testScheme,
		Recorder:       record.NewFakeRecorder(16),
		NexusClient:    nexusclient.NewClient(nexusclient.NewEndpointValidator([]string{"*.westyx.dev"})),
		TokenRequester: requester,
		BridgeAudience: "nexus-eso-bridge",
		BridgeTokenTTL: 15 * time.Minute,
		Now:            func() time.Time { return now },
	}

	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "prod-conn"}}
	res, err := reconciler.Reconcile(ctx, req)
	if err != nil {
		t.Fatalf("first Reconcile err = %v", err)
	}
	if res.RequeueAfter != 7*time.Minute+30*time.Second {
		t.Fatalf("RequeueAfter = %v, want 7m30s (50%% of 15m TTL)", res.RequeueAfter)
	}
	if requester.lastAudience != "nexus-eso-bridge" || requester.lastExp != 900 || requester.lastSA != "eso-sa" {
		t.Fatalf("unexpected TokenRequest params: aud=%q exp=%d sa=%q", requester.lastAudience, requester.lastExp, requester.lastSA)
	}

	var tokenSec corev1.Secret
	if err := testClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: "eso-bridge-token"}, &tokenSec); err != nil {
		t.Fatalf("getting minted caller token Secret: %v", err)
	}
	if tokenSec.Labels[v1alpha1.ESOWebhookSecretTypeLabel] != v1alpha1.ESOWebhookSecretTypeValue {
		t.Fatalf("missing ESO webhook label: %+v", tokenSec.Labels)
	}
	if string(tokenSec.Data[controller.BridgeTokenSecretKey]) != "minted-jwt-1" {
		t.Fatalf("token = %q, want minted-jwt-1", tokenSec.Data[controller.BridgeTokenSecretKey])
	}
	if !metav1.IsControlledBy(&tokenSec, conn) {
		t.Fatalf("minted token Secret is not owned by NexusConnection")
	}

	// Immediate re-reconcile (e.g. triggered by Secret watch) MUST NOT re-mint before 50% TTL.
	now = now.Add(1 * time.Minute)
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("immediate Reconcile err = %v", err)
	}
	if err := testClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: "eso-bridge-token"}, &tokenSec); err != nil {
		t.Fatalf("getting token Secret after immediate reconcile: %v", err)
	}
	if string(tokenSec.Data[controller.BridgeTokenSecretKey]) != "minted-jwt-1" {
		t.Fatalf("token rotated prematurely before 50%% TTL: got %q", tokenSec.Data[controller.BridgeTokenSecretKey])
	}

	// Once 50% TTL (7m30s) elapses, next reconcile rotates the token.
	now = now.Add(7 * time.Minute)
	if _, err := reconciler.Reconcile(ctx, req); err != nil {
		t.Fatalf("rotation Reconcile err = %v", err)
	}
	if err := testClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: "eso-bridge-token"}, &tokenSec); err != nil {
		t.Fatalf("getting rotated caller token Secret: %v", err)
	}
	if string(tokenSec.Data[controller.BridgeTokenSecretKey]) != "minted-jwt-2" {
		t.Fatalf("rotated token = %q, want minted-jwt-2", tokenSec.Data[controller.BridgeTokenSecretKey])
	}
}
