package controller

import (
	"context"
	"fmt"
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
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/westyxdev/nexus-k8s-operator/api/v1alpha1"
	"github.com/westyxdev/nexus-k8s-operator/internal/nexusclient"
)

const (
	// DefaultBridgeTokenTTL is the 15-minute lifetime of operator-minted ESO bridge caller tokens.
	DefaultBridgeTokenTTL = 15 * time.Minute
	// BridgeTokenSecretKey is the Secret data key written for ESO webhook provider authentication.
	BridgeTokenSecretKey = "token"
	// TokenIssuedAtAnnotation records the RFC3339 timestamp when the bridge token was minted.
	TokenIssuedAtAnnotation = "nexus.westyx.dev/token-issued-at"
)

// NexusConnectionReconciler validates NexusConnection objects and mints/rotates ESO bridge caller tokens.
type NexusConnectionReconciler struct {
	client.Client
	APIReader      client.Reader
	Scheme         *runtime.Scheme
	Recorder       record.EventRecorder
	NexusClient    *nexusclient.Client
	TokenRequester nexusclient.TokenRequester
	BridgeAudience string
	BridgeTokenTTL time.Duration
	Now            func() time.Time
}

// Reconcile validates the connection endpoint/auth and reconciles ESO bridge caller token Secrets.
func (r *NexusConnectionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var conn v1alpha1.NexusConnection
	if err := r.Get(ctx, req.NamespacedName, &conn); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if _, err := r.NexusClient.ValidateEndpoint(conn.Spec.Endpoint); err != nil {
		return r.setFailed(ctx, &conn, v1alpha1.ReasonEndpointNotAllowed, err.Error())
	}

	hasWIF := conn.Spec.Auth.WIF != nil
	hasAPIKey := conn.Spec.Auth.APIKeySecretRef != nil
	if hasWIF == hasAPIKey {
		return r.setFailed(
			ctx,
			&conn,
			v1alpha1.ReasonInvalidConfig,
			"auth must specify exactly one of wif or apiKeySecretRef",
		)
	}

	if conn.Spec.ESOBridge == nil || len(conn.Spec.ESOBridge.AllowedCallers) == 0 {
		return r.markValidWithoutBridge(ctx, &conn)
	}

	if err := validateUniqueCallerSecrets(conn.Spec.ESOBridge.AllowedCallers); err != nil {
		return r.setFailed(ctx, &conn, v1alpha1.ReasonInvalidConfig, err.Error())
	}

	return r.reconcileBridgeCallers(ctx, &conn)
}

func (r *NexusConnectionReconciler) markValidWithoutBridge(
	ctx context.Context,
	conn *v1alpha1.NexusConnection,
) (ctrl.Result, error) {
	conn.Status.MintedCallers = 0
	conn.Status.ObservedGeneration = conn.Generation
	meta.SetStatusCondition(&conn.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: conn.Generation,
		Reason:             v1alpha1.ReasonSynced,
		Message:            "NexusConnection valid",
	})
	if err := r.Status().Update(ctx, conn); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func validateUniqueCallerSecrets(callers []v1alpha1.ESOBridgeCaller) error {
	seen := make(map[string]struct{}, len(callers))
	for _, caller := range callers {
		if _, dup := seen[caller.TokenSecretName]; dup {
			return fmt.Errorf("duplicate esoBridge.allowedCallers tokenSecretName %q", caller.TokenSecretName)
		}
		seen[caller.TokenSecretName] = struct{}{}
	}
	return nil
}

func (r *NexusConnectionReconciler) reconcileBridgeCallers(
	ctx context.Context,
	conn *v1alpha1.NexusConnection,
) (ctrl.Result, error) {
	ttl := r.effectiveBridgeTTL()
	halfTTL := ttl / 2
	aud := r.effectiveBridgeAudience()
	expSeconds := max(int64(ttl.Seconds()), int64(600))
	now := r.now()

	nextRequeue := halfTTL
	minted := int32(0)

	for _, caller := range conn.Spec.ESOBridge.AllowedCallers {
		remaining, reason, err := r.reconcileSingleCaller(ctx, conn, caller, aud, expSeconds, now, halfTTL)
		if err != nil {
			return r.setFailed(ctx, conn, reason, err.Error())
		}
		if remaining < nextRequeue {
			nextRequeue = remaining
		}
		minted++
	}

	nextRequeue = max(nextRequeue, time.Second)
	if err := r.updateReadyStatusIfNeeded(ctx, conn, minted); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: nextRequeue}, nil
}

func (r *NexusConnectionReconciler) reconcileSingleCaller(
	ctx context.Context,
	conn *v1alpha1.NexusConnection,
	caller v1alpha1.ESOBridgeCaller,
	aud string,
	expSeconds int64,
	now time.Time,
	halfTTL time.Duration,
) (time.Duration, string, error) {
	remaining, needsMint, err := r.checkTokenFreshness(ctx, conn, caller.TokenSecretName, now, halfTTL)
	if err != nil {
		return 0, v1alpha1.ReasonTargetOwnershipConflict, err
	}
	if !needsMint {
		return remaining, "", nil
	}

	token, err := r.TokenRequester.RequestToken(ctx, conn.Namespace, caller.ServiceAccountName, aud, expSeconds)
	if err != nil {
		return 0, v1alpha1.ReasonSyncError, fmt.Errorf("minting ESO bridge token for SA %q: %w", caller.ServiceAccountName, err)
	}
	if err := r.upsertCallerTokenSecret(ctx, conn, caller.TokenSecretName, token, now); err != nil {
		return 0, v1alpha1.ReasonTargetOwnershipConflict, err
	}
	return halfTTL, "", nil
}

func (r *NexusConnectionReconciler) updateReadyStatusIfNeeded(
	ctx context.Context,
	conn *v1alpha1.NexusConnection,
	minted int32,
) error {
	unchanged := conn.Status.MintedCallers == minted &&
		conn.Status.ObservedGeneration == conn.Generation &&
		meta.IsStatusConditionTrue(conn.Status.Conditions, v1alpha1.ConditionReady)
	if unchanged {
		return nil
	}
	conn.Status.MintedCallers = minted
	conn.Status.ObservedGeneration = conn.Generation
	meta.SetStatusCondition(&conn.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: conn.Generation,
		Reason:             v1alpha1.ReasonSynced,
		Message:            fmt.Sprintf("Minted %d ESO bridge caller token(s)", minted),
	})
	return r.Status().Update(ctx, conn)
}

func (r *NexusConnectionReconciler) effectiveBridgeTTL() time.Duration {
	if r.BridgeTokenTTL <= 0 {
		return DefaultBridgeTokenTTL
	}
	return r.BridgeTokenTTL
}

func (r *NexusConnectionReconciler) effectiveBridgeAudience() string {
	if r.BridgeAudience == "" {
		return "nexus-eso-bridge"
	}
	return r.BridgeAudience
}

// SetupWithManager registers the NexusConnectionReconciler with the manager.
func (r *NexusConnectionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.NexusConnection{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&corev1.Secret{}).
		Complete(r)
}

func (r *NexusConnectionReconciler) checkTokenFreshness(
	ctx context.Context,
	conn *v1alpha1.NexusConnection,
	secretName string,
	now time.Time,
	halfTTL time.Duration,
) (time.Duration, bool, error) {
	key := types.NamespacedName{Namespace: conn.Namespace, Name: secretName}
	var existing corev1.Secret
	err := r.reader().Get(ctx, key, &existing)
	if apierrors.IsNotFound(err) {
		return 0, true, nil
	}
	if err != nil {
		return 0, false, err
	}

	if !isOwnedByNexusConnection(&existing, conn) {
		return 0, false, fmt.Errorf("tokenSecretName %s/%s is not owned by NexusConnection %q", conn.Namespace, secretName, conn.Name)
	}
	if len(existing.Data[BridgeTokenSecretKey]) == 0 {
		return 0, true, nil
	}
	issuedStr := existing.Annotations[TokenIssuedAtAnnotation]
	if issuedStr == "" {
		return 0, true, nil
	}
	issuedAt, err := time.Parse(time.RFC3339, issuedStr)
	if err != nil {
		return 0, true, nil
	}
	elapsed := now.Sub(issuedAt)
	if elapsed >= halfTTL {
		return 0, true, nil
	}
	return halfTTL - elapsed, false, nil
}

func (r *NexusConnectionReconciler) upsertCallerTokenSecret(
	ctx context.Context,
	conn *v1alpha1.NexusConnection,
	secretName string,
	token string,
	issuedAt time.Time,
) error {
	key := types.NamespacedName{Namespace: conn.Namespace, Name: secretName}
	var existing corev1.Secret
	err := r.reader().Get(ctx, key, &existing)
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}

	labels := map[string]string{
		v1alpha1.ESOWebhookSecretTypeLabel: v1alpha1.ESOWebhookSecretTypeValue,
		v1alpha1.ManagedByLabel:            v1alpha1.ManagedByValue,
	}
	annotations := map[string]string{
		v1alpha1.OwnerUIDAnnotation: string(conn.UID),
		TokenIssuedAtAnnotation:     issuedAt.UTC().Format(time.RFC3339),
	}

	if err == nil {
		if !isOwnedByNexusConnection(&existing, conn) {
			return fmt.Errorf("tokenSecretName %s/%s is not owned by NexusConnection %q", conn.Namespace, secretName, conn.Name)
		}
		existing.Labels = labels
		existing.Annotations = annotations
		existing.Data = map[string][]byte{BridgeTokenSecretKey: []byte(token)}
		if err := controllerutil.SetControllerReference(conn, &existing, r.Scheme); err != nil {
			return err
		}
		return r.Update(ctx, &existing)
	}

	created := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   conn.Namespace,
			Name:        secretName,
			Labels:      labels,
			Annotations: annotations,
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{BridgeTokenSecretKey: []byte(token)},
	}
	if err := controllerutil.SetControllerReference(conn, created, r.Scheme); err != nil {
		return err
	}
	return r.Create(ctx, created)
}

func isOwnedByNexusConnection(obj metav1.Object, conn *v1alpha1.NexusConnection) bool {
	if metav1.IsControlledBy(obj, conn) {
		return true
	}
	return obj.GetLabels()[v1alpha1.ManagedByLabel] == v1alpha1.ManagedByValue &&
		obj.GetAnnotations()[v1alpha1.OwnerUIDAnnotation] == string(conn.UID)
}

func (r *NexusConnectionReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *NexusConnectionReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *NexusConnectionReconciler) setFailed(
	ctx context.Context,
	conn *v1alpha1.NexusConnection,
	reason string,
	message string,
) (ctrl.Result, error) {
	if r.Recorder != nil {
		r.Recorder.Event(conn, corev1.EventTypeWarning, reason, message)
	}
	meta.SetStatusCondition(&conn.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: conn.Generation,
		Reason:             reason,
		Message:            message,
	})
	conn.Status.ObservedGeneration = conn.Generation
	_ = r.Status().Update(ctx, conn)
	return ctrl.Result{RequeueAfter: 1 * time.Minute}, nil
}
