package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/westyxdev/nexus-k8s-operator/api/v1alpha1"
	"github.com/westyxdev/nexus-k8s-operator/internal/nexusclient"
)

const (
	defaultRefreshInterval = 5 * time.Minute
	minRefreshInterval     = 30 * time.Second
)

// NexusSecretReconciler reconciles NexusSecret objects into Kubernetes Secrets and ConfigMaps.
type NexusSecretReconciler struct {
	client.Client
	APIReader      client.Reader
	Scheme         *runtime.Scheme
	Recorder       record.EventRecorder
	NexusClient    *nexusclient.Client
	TokenRequester nexusclient.TokenRequester
	WIFAudience    string
	AllowRollout   bool
	StreamManager  *StreamManager

	wifMu    sync.Mutex
	wifCreds map[string]*nexusclient.WIFCredential
}

// Reconcile synchronizes a NexusSecret with Nexus and updates target K8s resources safely.
func (r *NexusSecretReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	start := time.Now()

	var nsSecret v1alpha1.NexusSecret
	if err := r.Get(ctx, req.NamespacedName, &nsSecret); err != nil {
		if apierrors.IsNotFound(err) {
			if r.StreamManager != nil {
				r.StreamManager.Stop(req.NamespacedName)
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	refreshInterval := effectiveRefreshInterval(nsSecret.Spec.RefreshInterval)

	if reason, err := r.validateSpec(&nsSecret); err != nil {
		return r.failConfig(ctx, &nsSecret, reason, err.Error(), refreshInterval)
	}

	normalizedEndpoint, creds, credSig, reason, err := r.resolveEndpointAndCreds(ctx, &nsSecret)
	if err != nil {
		return r.failConfig(ctx, &nsSecret, reason, err.Error(), refreshInterval)
	}

	sseEnabled := nsSecret.Spec.SSEEnabled == nil || *nsSecret.Spec.SSEEnabled
	r.syncStreamSubscription(req.NamespacedName, sseEnabled, normalizedEndpoint, credSig, creds)

	etagToSend := r.effectiveETag(ctx, &nsSecret)
	syncRes, err := r.NexusClient.Sync(ctx, normalizedEndpoint, creds, etagToSend)
	syncDurationSeconds.WithLabelValues(nsSecret.Namespace, nsSecret.Name).Observe(time.Since(start).Seconds())
	if err != nil {
		return r.handleSyncError(ctx, &nsSecret, sseEnabled, refreshInterval, err)
	}

	if syncRes.NotModified {
		return r.handleNotModified(ctx, &nsSecret, syncRes.ETag, sseEnabled, refreshInterval)
	}

	return r.applySyncResult(ctx, &nsSecret, syncRes, sseEnabled, refreshInterval)
}

func (r *NexusSecretReconciler) validateSpec(nsSecret *v1alpha1.NexusSecret) (string, error) {
	if nsSecret.Spec.TargetSecret == nil && nsSecret.Spec.TargetConfigMap == nil {
		return v1alpha1.ReasonInvalidConfig, errors.New("at least one of targetSecret or targetConfigMap must be specified")
	}
	if err := validateTargetSpecs(nsSecret); err != nil {
		return v1alpha1.ReasonInvalidConfig, err
	}
	if nsSecret.Spec.Rollout != nil && nsSecret.Spec.Rollout.Enabled && !r.AllowRollout {
		return v1alpha1.ReasonInvalidConfig, errors.New("rollout is disabled in operator configuration (--enable-rollout=false)")
	}
	return "", nil
}

func (r *NexusSecretReconciler) resolveEndpointAndCreds(
	ctx context.Context,
	nsSecret *v1alpha1.NexusSecret,
) (string, nexusclient.CredentialProvider, string, string, error) {
	endpoint, authSpec, err := r.resolveConnection(ctx, nsSecret)
	if err != nil {
		return "", nil, "", v1alpha1.ReasonInvalidConfig, err
	}
	normalizedEndpoint, err := r.NexusClient.ValidateEndpoint(endpoint)
	if err != nil {
		return "", nil, "", v1alpha1.ReasonEndpointNotAllowed, err
	}
	creds, credSig, err := r.resolveCredentials(ctx, nsSecret.Namespace, normalizedEndpoint, authSpec)
	if err != nil {
		return "", nil, "", v1alpha1.ReasonInvalidConfig, err
	}
	return normalizedEndpoint, creds, credSig, "", nil
}

func (r *NexusSecretReconciler) syncStreamSubscription(
	key types.NamespacedName,
	sseEnabled bool,
	endpoint string,
	credSig string,
	creds nexusclient.CredentialProvider,
) {
	if r.StreamManager == nil {
		return
	}
	if sseEnabled {
		r.StreamManager.Ensure(key, endpoint+"|"+credSig, endpoint, creds)
		return
	}
	r.StreamManager.Stop(key)
}

func (r *NexusSecretReconciler) effectiveETag(ctx context.Context, nsSecret *v1alpha1.NexusSecret) string {
	etag := nsSecret.Status.ETag
	if etag == "" {
		return ""
	}
	if nsSecret.Status.ObservedGeneration != nsSecret.Generation || !r.targetsExistAndOwned(ctx, nsSecret) {
		return ""
	}
	return etag
}

func (r *NexusSecretReconciler) handleSyncError(
	ctx context.Context,
	nsSecret *v1alpha1.NexusSecret,
	sseEnabled bool,
	refreshInterval time.Duration,
	syncErr error,
) (ctrl.Result, error) {
	// Fail-safe: never delete or clear existing Secret/ConfigMap on upstream error.
	log.FromContext(ctx).Error(syncErr, "Nexus sync failed; preserving last-known-good targets")
	syncTotal.WithLabelValues(nsSecret.Namespace, nsSecret.Name, "error").Inc()
	syncErrorsTotal.WithLabelValues(nsSecret.Namespace, nsSecret.Name, v1alpha1.ReasonSyncError).Inc()
	r.recordEvent(nsSecret, corev1.EventTypeWarning, v1alpha1.ReasonSyncError, syncErr.Error())
	r.setStreamCondition(nsSecret, sseEnabled)
	meta.SetStatusCondition(&nsSecret.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: nsSecret.Generation,
		Reason:             v1alpha1.ReasonSyncError,
		Message:            syncErr.Error(),
	})
	nsSecret.Status.ObservedGeneration = nsSecret.Generation
	_ = r.Status().Update(ctx, nsSecret)
	return ctrl.Result{RequeueAfter: refreshInterval}, nil
}

func (r *NexusSecretReconciler) handleNotModified(
	ctx context.Context,
	nsSecret *v1alpha1.NexusSecret,
	etag string,
	sseEnabled bool,
	refreshInterval time.Duration,
) (ctrl.Result, error) {
	now := metav1.Now()
	syncTotal.WithLabelValues(nsSecret.Namespace, nsSecret.Name, "not_modified").Inc()
	nsSecret.Status.LastSyncedAt = &now
	nsSecret.Status.ObservedGeneration = nsSecret.Generation
	if etag != "" {
		nsSecret.Status.ETag = etag
	}
	r.setStreamCondition(nsSecret, sseEnabled)
	meta.SetStatusCondition(&nsSecret.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: nsSecret.Generation,
		Reason:             v1alpha1.ReasonSynced,
		Message:            "Sync up to date (304 Not Modified)",
	})
	if err := r.Status().Update(ctx, nsSecret); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: refreshInterval}, nil
}

func (r *NexusSecretReconciler) applySyncResult(
	ctx context.Context,
	nsSecret *v1alpha1.NexusSecret,
	syncRes *nexusclient.SyncResult,
	sseEnabled bool,
	refreshInterval time.Duration,
) (ctrl.Result, error) {
	secretData, err := renderSecretData(syncRes.Response, nsSecret.Spec.TargetSecret)
	if err != nil {
		return r.failConfig(ctx, nsSecret, v1alpha1.ReasonSyncError, err.Error(), refreshInterval)
	}
	configData, err := renderConfigMapData(syncRes.Response, nsSecret.Spec.TargetConfigMap)
	if err != nil {
		return r.failConfig(ctx, nsSecret, v1alpha1.ReasonSyncError, err.Error(), refreshInterval)
	}

	contentHash := computeContentHash(secretData, configData)
	if res, handled, err := r.reconcileTargets(ctx, nsSecret, secretData, configData, refreshInterval); handled || err != nil {
		return res, err
	}

	err = TriggerRollouts(
		ctx,
		r.reader(),
		r.Client,
		nsSecret.Namespace,
		nsSecret.Spec.Rollout,
		contentHash,
	)
	if err != nil {
		log.FromContext(ctx).Error(err, "Rollout trigger failed")
		r.recordEvent(nsSecret, corev1.EventTypeWarning, "RolloutError", err.Error())
		return ctrl.Result{}, err
	}

	now := metav1.Now()
	syncTotal.WithLabelValues(nsSecret.Namespace, nsSecret.Name, "synced").Inc()
	nsSecret.Status.LastSyncedAt = &now
	nsSecret.Status.ETag = syncRes.ETag
	nsSecret.Status.SyncedSecretCount = int32(len(secretData))
	nsSecret.Status.SyncedConfigCount = int32(len(configData))
	nsSecret.Status.ContentHash = contentHash
	nsSecret.Status.ObservedGeneration = nsSecret.Generation
	r.setStreamCondition(nsSecret, sseEnabled)
	meta.SetStatusCondition(&nsSecret.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: nsSecret.Generation,
		Reason:             v1alpha1.ReasonSynced,
		Message:            fmt.Sprintf("Synced %d secrets and %d configs", len(secretData), len(configData)),
	})

	if err := r.Status().Update(ctx, nsSecret); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: refreshInterval}, nil
}

func (r *NexusSecretReconciler) reconcileTargets(
	ctx context.Context,
	nsSecret *v1alpha1.NexusSecret,
	secretData map[string][]byte,
	configData map[string]string,
	refreshInterval time.Duration,
) (ctrl.Result, bool, error) {
	if nsSecret.Spec.TargetSecret != nil {
		if err := r.reconcileTargetSecret(ctx, nsSecret, secretData); err != nil {
			if errors.Is(err, errTargetOwnershipConflict) {
				res, failErr := r.failConfig(ctx, nsSecret, v1alpha1.ReasonTargetOwnershipConflict, err.Error(), refreshInterval)
				return res, true, failErr
			}
			return ctrl.Result{}, false, err
		}
	}
	if nsSecret.Spec.TargetConfigMap != nil {
		if err := r.reconcileTargetConfigMap(ctx, nsSecret, configData); err != nil {
			if errors.Is(err, errTargetOwnershipConflict) {
				res, failErr := r.failConfig(ctx, nsSecret, v1alpha1.ReasonTargetOwnershipConflict, err.Error(), refreshInterval)
				return res, true, failErr
			}
			return ctrl.Result{}, false, err
		}
	}
	return ctrl.Result{}, false, nil
}

// SetupWithManager registers the NexusSecretReconciler and watches NexusConnections + SSE events.
func (r *NexusSecretReconciler) SetupWithManager(mgr ctrl.Manager) error {
	ctrlBuilder := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.NexusSecret{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&corev1.Secret{}).
		Owns(&corev1.ConfigMap{}).
		Watches(
			&v1alpha1.NexusConnection{},
			handler.EnqueueRequestsFromMapFunc(r.requestsForConnection),
		)

	if r.StreamManager != nil {
		ctrlBuilder = ctrlBuilder.WatchesRawSource(
			source.Channel(r.StreamManager.Events(), &handler.EnqueueRequestForObject{}),
		)
	}
	return ctrlBuilder.Complete(r)
}

func (r *NexusSecretReconciler) requestsForConnection(
	ctx context.Context,
	obj client.Object,
) []reconcile.Request {
	var list v1alpha1.NexusSecretList
	if err := r.List(ctx, &list, client.InNamespace(obj.GetNamespace())); err != nil {
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for _, item := range list.Items {
		if item.Spec.ConnectionRef != nil && item.Spec.ConnectionRef.Name == obj.GetName() {
			reqs = append(reqs, reconcile.Request{
				NamespacedName: types.NamespacedName{
					Namespace: item.Namespace,
					Name:      item.Name,
				},
			})
		}
	}
	return reqs
}

var errTargetOwnershipConflict = errors.New("target resource is already owned or unmanaged by another controller")

func (r *NexusSecretReconciler) reconcileTargetSecret(
	ctx context.Context,
	owner *v1alpha1.NexusSecret,
	data map[string][]byte,
) error {
	spec := owner.Spec.TargetSecret
	key := types.NamespacedName{Namespace: owner.Namespace, Name: spec.Name}

	var existing corev1.Secret
	err := r.reader().Get(ctx, key, &existing)
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}

	if err == nil {
		if !isOwnedByNexusSecret(&existing, owner) {
			return fmt.Errorf("%w: Secret %s/%s", errTargetOwnershipConflict, owner.Namespace, spec.Name)
		}
		existing.Labels = mergeOwnedLabels(existing.Labels, spec.Labels)
		existing.Annotations = mergeOwnedAnnotations(existing.Annotations, spec.Annotations, owner.UID)
		existing.Data = data
		if err := controllerutil.SetControllerReference(owner, &existing, r.Scheme); err != nil {
			return err
		}
		return r.Update(ctx, &existing)
	}

	secretType := spec.Type
	if secretType == "" {
		secretType = corev1.SecretTypeOpaque
	}
	created := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   owner.Namespace,
			Name:        spec.Name,
			Labels:      mergeOwnedLabels(nil, spec.Labels),
			Annotations: mergeOwnedAnnotations(nil, spec.Annotations, owner.UID),
		},
		Type: secretType,
		Data: data,
	}
	if err := controllerutil.SetControllerReference(owner, created, r.Scheme); err != nil {
		return err
	}
	return r.Create(ctx, created)
}

func (r *NexusSecretReconciler) reconcileTargetConfigMap(
	ctx context.Context,
	owner *v1alpha1.NexusSecret,
	data map[string]string,
) error {
	spec := owner.Spec.TargetConfigMap
	key := types.NamespacedName{Namespace: owner.Namespace, Name: spec.Name}

	var existing corev1.ConfigMap
	err := r.reader().Get(ctx, key, &existing)
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}

	if err == nil {
		if !isOwnedByNexusSecret(&existing, owner) {
			return fmt.Errorf("%w: ConfigMap %s/%s", errTargetOwnershipConflict, owner.Namespace, spec.Name)
		}
		existing.Labels = mergeOwnedLabels(existing.Labels, spec.Labels)
		existing.Annotations = mergeOwnedAnnotations(existing.Annotations, spec.Annotations, owner.UID)
		existing.Data = data
		if err := controllerutil.SetControllerReference(owner, &existing, r.Scheme); err != nil {
			return err
		}
		return r.Update(ctx, &existing)
	}

	created := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   owner.Namespace,
			Name:        spec.Name,
			Labels:      mergeOwnedLabels(nil, spec.Labels),
			Annotations: mergeOwnedAnnotations(nil, spec.Annotations, owner.UID),
		},
		Data: data,
	}
	if err := controllerutil.SetControllerReference(owner, created, r.Scheme); err != nil {
		return err
	}
	return r.Create(ctx, created)
}

func isOwnedByNexusSecret(obj metav1.Object, owner *v1alpha1.NexusSecret) bool {
	if metav1.IsControlledBy(obj, owner) {
		return true
	}
	labels := obj.GetLabels()
	annotations := obj.GetAnnotations()
	return labels[v1alpha1.ManagedByLabel] == v1alpha1.ManagedByValue &&
		annotations[v1alpha1.OwnerUIDAnnotation] == string(owner.UID)
}

func mergeOwnedLabels(existing, desired map[string]string) map[string]string {
	out := map[string]string{}
	maps.Copy(out, existing)
	maps.Copy(out, desired)
	out[v1alpha1.ManagedByLabel] = v1alpha1.ManagedByValue
	return out
}

func mergeOwnedAnnotations(existing, desired map[string]string, ownerUID types.UID) map[string]string {
	out := map[string]string{}
	maps.Copy(out, existing)
	maps.Copy(out, desired)
	out[v1alpha1.OwnerUIDAnnotation] = string(ownerUID)
	return out
}

func (r *NexusSecretReconciler) targetsExistAndOwned(ctx context.Context, nsSecret *v1alpha1.NexusSecret) bool {
	if nsSecret.Spec.TargetSecret != nil {
		var sec corev1.Secret
		key := types.NamespacedName{Namespace: nsSecret.Namespace, Name: nsSecret.Spec.TargetSecret.Name}
		if err := r.reader().Get(ctx, key, &sec); err != nil || !isOwnedByNexusSecret(&sec, nsSecret) {
			return false
		}
	}
	if nsSecret.Spec.TargetConfigMap != nil {
		var cm corev1.ConfigMap
		key := types.NamespacedName{Namespace: nsSecret.Namespace, Name: nsSecret.Spec.TargetConfigMap.Name}
		if err := r.reader().Get(ctx, key, &cm); err != nil || !isOwnedByNexusSecret(&cm, nsSecret) {
			return false
		}
	}
	return true
}

func (r *NexusSecretReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func validateTargetSpecs(nsSecret *v1alpha1.NexusSecret) error {
	if ts := nsSecret.Spec.TargetSecret; ts != nil {
		if ts.Type != "" && !isAllowedSecretType(ts.Type) {
			return fmt.Errorf("targetSecret.type %q is not allowed", ts.Type)
		}
		if err := rejectReservedMetadataKeys("targetSecret.labels", ts.Labels); err != nil {
			return err
		}
		if err := rejectReservedMetadataKeys("targetSecret.annotations", ts.Annotations); err != nil {
			return err
		}
	}
	if tc := nsSecret.Spec.TargetConfigMap; tc != nil {
		if err := rejectReservedMetadataKeys("targetConfigMap.labels", tc.Labels); err != nil {
			return err
		}
		if err := rejectReservedMetadataKeys("targetConfigMap.annotations", tc.Annotations); err != nil {
			return err
		}
	}
	return nil
}

func isAllowedSecretType(secretType corev1.SecretType) bool {
	switch secretType {
	case corev1.SecretTypeOpaque,
		corev1.SecretTypeTLS,
		corev1.SecretTypeDockerConfigJson,
		corev1.SecretTypeBasicAuth,
		corev1.SecretTypeSSHAuth:
		return true
	default:
		return false
	}
}

func rejectReservedMetadataKeys(field string, values map[string]string) error {
	for k := range values {
		lower := strings.ToLower(k)
		if strings.HasPrefix(lower, "kubernetes.io/") ||
			strings.HasPrefix(lower, "k8s.io/") ||
			strings.HasPrefix(lower, "nexus.westyx.dev/") {
			return fmt.Errorf("%s cannot set reserved key %q", field, k)
		}
	}
	return nil
}

func (r *NexusSecretReconciler) resolveConnection(
	ctx context.Context,
	nsSecret *v1alpha1.NexusSecret,
) (string, v1alpha1.AuthSpec, error) {
	hasRef := nsSecret.Spec.ConnectionRef != nil
	hasInline := nsSecret.Spec.Endpoint != "" || nsSecret.Spec.Auth != nil

	if hasRef && hasInline {
		return "", v1alpha1.AuthSpec{}, errors.New("connectionRef and inline endpoint/auth are mutually exclusive")
	}
	if !hasRef && !hasInline {
		return "", v1alpha1.AuthSpec{}, errors.New("either connectionRef or inline endpoint and auth must be set")
	}

	if hasRef {
		var conn v1alpha1.NexusConnection
		key := types.NamespacedName{Namespace: nsSecret.Namespace, Name: nsSecret.Spec.ConnectionRef.Name}
		if err := r.Get(ctx, key, &conn); err != nil {
			return "", v1alpha1.AuthSpec{}, fmt.Errorf("fetching NexusConnection %q: %w", key.Name, err)
		}
		return conn.Spec.Endpoint, conn.Spec.Auth, nil
	}

	if nsSecret.Spec.Endpoint == "" || nsSecret.Spec.Auth == nil {
		return "", v1alpha1.AuthSpec{}, errors.New("inline endpoint and auth are both required when connectionRef is omitted")
	}
	return nsSecret.Spec.Endpoint, *nsSecret.Spec.Auth, nil
}

func (r *NexusSecretReconciler) resolveCredentials(
	ctx context.Context,
	namespace string,
	endpoint string,
	authSpec v1alpha1.AuthSpec,
) (nexusclient.CredentialProvider, string, error) {
	hasWIF := authSpec.WIF != nil
	hasAPIKey := authSpec.APIKeySecretRef != nil

	if hasWIF == hasAPIKey {
		return nil, "", errors.New("auth must specify exactly one of wif or apiKeySecretRef")
	}

	if hasWIF {
		saName := strings.TrimSpace(authSpec.WIF.ServiceAccountRef.Name)
		if saName == "" {
			return nil, "", errors.New("auth.wif.serviceAccountRef.name is required")
		}
		aud := r.WIFAudience
		if aud == "" {
			aud = "westyx-nexus"
		}
		credKey := namespace + "|" + saName + "|" + endpoint + "|" + aud
		return r.getOrCreateWIFCred(credKey, endpoint, namespace, saName, aud), credKey, nil
	}

	ref := authSpec.APIKeySecretRef
	var sec corev1.Secret
	if err := r.reader().Get(ctx, types.NamespacedName{Namespace: namespace, Name: ref.Name}, &sec); err != nil {
		return nil, "", fmt.Errorf("fetching apiKeySecretRef %q: %w", ref.Name, err)
	}
	if sec.Labels[v1alpha1.APIKeySecretTypeLabel] != v1alpha1.APIKeySecretTypeValue {
		return nil, "", fmt.Errorf(
			"apiKeySecretRef Secret %q must carry label %s=%s",
			ref.Name,
			v1alpha1.APIKeySecretTypeLabel,
			v1alpha1.APIKeySecretTypeValue,
		)
	}
	rawKey, ok := sec.Data[ref.Key]
	if !ok {
		return nil, "", fmt.Errorf("apiKeySecretRef Secret %q missing key %q", ref.Name, ref.Key)
	}
	cred, err := nexusclient.NewAPIKeyCredential(string(rawKey))
	if err != nil {
		return nil, "", err
	}
	sig := fmt.Sprintf("apikey|%s|%s|%s", ref.Name, ref.Key, sec.ResourceVersion)
	return cred, sig, nil
}

func (r *NexusSecretReconciler) getOrCreateWIFCred(
	key string,
	endpoint string,
	namespace string,
	saName string,
	audience string,
) *nexusclient.WIFCredential {
	r.wifMu.Lock()
	defer r.wifMu.Unlock()
	if r.wifCreds == nil {
		r.wifCreds = map[string]*nexusclient.WIFCredential{}
	}
	if existing, ok := r.wifCreds[key]; ok {
		return existing
	}
	cred := nexusclient.NewWIFCredential(nexusclient.WIFCredentialOptions{
		Endpoint:       endpoint,
		Namespace:      namespace,
		ServiceAccount: saName,
		Audience:       audience,
		Requester:      r.TokenRequester,
		HTTPClient:     r.NexusClient.HTTPClient(),
	})
	r.wifCreds[key] = cred
	return cred
}

func (r *NexusSecretReconciler) failConfig(
	ctx context.Context,
	nsSecret *v1alpha1.NexusSecret,
	reason string,
	message string,
	requeueAfter time.Duration,
) (ctrl.Result, error) {
	if r.StreamManager != nil {
		r.StreamManager.Stop(types.NamespacedName{Namespace: nsSecret.Namespace, Name: nsSecret.Name})
	}
	syncTotal.WithLabelValues(nsSecret.Namespace, nsSecret.Name, "error").Inc()
	syncErrorsTotal.WithLabelValues(nsSecret.Namespace, nsSecret.Name, reason).Inc()
	r.recordEvent(nsSecret, corev1.EventTypeWarning, reason, message)
	meta.SetStatusCondition(&nsSecret.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: nsSecret.Generation,
		Reason:             reason,
		Message:            message,
	})
	nsSecret.Status.ObservedGeneration = nsSecret.Generation
	_ = r.Status().Update(ctx, nsSecret)
	return ctrl.Result{RequeueAfter: requeueAfter}, nil
}

func (r *NexusSecretReconciler) setStreamCondition(nsSecret *v1alpha1.NexusSecret, sseEnabled bool) {
	if !sseEnabled || r.StreamManager == nil {
		meta.SetStatusCondition(&nsSecret.Status.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionStreamConnected,
			Status:             metav1.ConditionFalse,
			ObservedGeneration: nsSecret.Generation,
			Reason:             v1alpha1.ReasonStreamFallback,
			Message:            "SSE disabled; using ETag polling",
		})
		return
	}

	key := types.NamespacedName{Namespace: nsSecret.Namespace, Name: nsSecret.Name}
	if r.StreamManager.IsConnected(key) {
		meta.SetStatusCondition(&nsSecret.Status.Conditions, metav1.Condition{
			Type:               v1alpha1.ConditionStreamConnected,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: nsSecret.Generation,
			Reason:             v1alpha1.ReasonStreamActive,
			Message:            "Connected to Nexus /v1/stream",
		})
		return
	}

	meta.SetStatusCondition(&nsSecret.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionStreamConnected,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: nsSecret.Generation,
		Reason:             v1alpha1.ReasonStreamFallback,
		Message:            "SSE disconnected; falling back to ETag polling",
	})
}

func (r *NexusSecretReconciler) recordEvent(obj runtime.Object, eventType, reason, message string) {
	if r.Recorder != nil {
		r.Recorder.Event(obj, eventType, reason, message)
	}
}

func effectiveRefreshInterval(d *metav1.Duration) time.Duration {
	if d == nil || d.Duration <= 0 {
		return defaultRefreshInterval
	}
	if d.Duration < minRefreshInterval {
		return minRefreshInterval
	}
	return d.Duration
}

func renderSecretData(
	resp *nexusclient.SyncResponse,
	spec *v1alpha1.TargetSecretSpec,
) (map[string][]byte, error) {
	if spec == nil {
		return nil, nil
	}
	decodeBase64 := spec.DecodeBase64Files == nil || *spec.DecodeBase64Files
	allowed := toKeySet(spec.Keys)
	out := make(map[string][]byte, len(resp.Secrets))
	for k, entry := range resp.Secrets {
		if len(allowed) > 0 && !allowed[k] {
			continue
		}
		val, err := nexusclient.DecodeSecretValue(entry, decodeBase64)
		if err != nil {
			return nil, fmt.Errorf("decoding secret key %q: %w", k, err)
		}
		out[k] = val
	}
	return out, nil
}

func renderConfigMapData(
	resp *nexusclient.SyncResponse,
	spec *v1alpha1.TargetConfigMapSpec,
) (map[string]string, error) {
	if spec == nil {
		return nil, nil
	}
	allowed := toKeySet(spec.Keys)
	out := make(map[string]string, len(resp.Configs))
	for k, entry := range resp.Configs {
		if len(allowed) > 0 && !allowed[k] {
			continue
		}
		val, err := nexusclient.FormatConfigValue(entry.Value)
		if err != nil {
			return nil, fmt.Errorf("formatting config key %q: %w", k, err)
		}
		out[k] = val
	}
	return out, nil
}

func toKeySet(keys []string) map[string]bool {
	if len(keys) == 0 {
		return nil
	}
	set := make(map[string]bool, len(keys))
	for _, k := range keys {
		set[k] = true
	}
	return set
}

func computeContentHash(secretData map[string][]byte, configData map[string]string) string {
	h := sha256.New()
	secretKeys := slices.Sorted(maps.Keys(secretData))
	for _, k := range secretKeys {
		_, _ = fmt.Fprintf(h, "S:%d:%s=%d:", len(k), k, len(secretData[k]))
		_, _ = h.Write(secretData[k])
		_, _ = h.Write([]byte{'\n'})
	}
	configKeys := slices.Sorted(maps.Keys(configData))
	for _, k := range configKeys {
		_, _ = fmt.Fprintf(h, "C:%d:%s=%d:%s\n", len(k), k, len(configData[k]), configData[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}
