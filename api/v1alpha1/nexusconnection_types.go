package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// APIKeySecretTypeLabel must be present on any Secret referenced by apiKeySecretRef.
	APIKeySecretTypeLabel = "nexus.westyx.dev/type"
	// APIKeySecretTypeValue is the required value of APIKeySecretTypeLabel.
	APIKeySecretTypeValue = "api-key"
	// APIKeyPrefix is the required prefix for Nexus secret API keys.
	APIKeyPrefix = "wxs_"

	// ESOWebhookSecretTypeLabel is applied to operator-minted ESO bridge caller token Secrets.
	ESOWebhookSecretTypeLabel = "external-secrets.io/type"
	// ESOWebhookSecretTypeValue is the required value for ESO v1 webhook secret selection.
	ESOWebhookSecretTypeValue = "webhook"

	// ManagedByLabel identifies Kubernetes resources managed by this operator.
	ManagedByLabel = "app.kubernetes.io/managed-by"
	// ManagedByValue is the canonical managed-by value for this operator.
	ManagedByValue = "nexus-k8s-operator"
	// OwnerUIDAnnotation records the owning NexusSecret UID for ownership verification.
	OwnerUIDAnnotation = "nexus.westyx.dev/owner-uid"
	// SyncHashAnnotation is patched onto workload pod templates when synced content changes.
	SyncHashAnnotation = "nexus.westyx.dev/sync-hash"

	// ConditionReady indicates whether the resource is reconciled and healthy.
	ConditionReady = "Ready"
	// ConditionStreamConnected indicates whether the live SSE stream is active.
	ConditionStreamConnected = "StreamConnected"

	// ReasonSynced indicates a successful sync.
	ReasonSynced = "Synced"
	// ReasonSyncError indicates a transient or upstream sync failure.
	ReasonSyncError = "SyncError"
	// ReasonInvalidConfig indicates a schema or runtime validation error.
	ReasonInvalidConfig = "InvalidConfig"
	// ReasonEndpointNotAllowed indicates the endpoint host violates --allowed-endpoint-hosts.
	ReasonEndpointNotAllowed = "EndpointNotAllowed"
	// ReasonTargetOwnershipConflict indicates an existing target object is not owned by this NexusSecret.
	ReasonTargetOwnershipConflict = "TargetOwnershipConflict"
	// ReasonStreamActive indicates an active SSE connection.
	ReasonStreamActive = "StreamActive"
	// ReasonStreamFallback indicates SSE is disabled or degraded to ETag polling.
	ReasonStreamFallback = "StreamFallback"
)

// ServiceAccountRef references a ServiceAccount in the same namespace.
type ServiceAccountRef struct {
	// Name of the ServiceAccount in the same namespace.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// APIKeySecretRef references an opt-in labeled Secret containing a wxs_ API key in the same namespace.
type APIKeySecretRef struct {
	// Name of the Secret in the same namespace. Must carry label nexus.westyx.dev/type=api-key.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Key within the Secret data containing the wxs_ API key.
	// +kubebuilder:validation:MinLength=1
	Key string `json:"key"`
}

// WIFAuthSpec configures keyless Kubernetes Workload Identity Federation via TokenRequest.
// Audience is intentionally omitted and pinned by the operator's --wif-audience flag.
type WIFAuthSpec struct {
	// ServiceAccountRef identifies the same-namespace ServiceAccount used for TokenRequest.
	ServiceAccountRef ServiceAccountRef `json:"serviceAccountRef"`
}

// AuthSpec defines how the operator authenticates to Nexus.
// Exactly one of WIF or APIKeySecretRef must be set.
type AuthSpec struct {
	// WIF configures keyless Kubernetes TokenRequest authentication.
	// +optional
	WIF *WIFAuthSpec `json:"wif,omitempty"`

	// APIKeySecretRef configures same-namespace wxs_ API key authentication.
	// +optional
	APIKeySecretRef *APIKeySecretRef `json:"apiKeySecretRef,omitempty"`
}

// ESOBridgeCaller authorizes a same-namespace ServiceAccount to query the ESO WIF bridge.
type ESOBridgeCaller struct {
	// ServiceAccountName is the authorized ServiceAccount name in the same namespace.
	// +kubebuilder:validation:MinLength=1
	ServiceAccountName string `json:"serviceAccountName"`

	// TokenSecretName is the same-namespace Secret where the operator mints and rotates
	// a short-lived bridge-audience projected token labeled external-secrets.io/type=webhook.
	// +kubebuilder:validation:MinLength=1
	TokenSecretName string `json:"tokenSecretName"`
}

// ESOBridgeSpec configures optional ESO v1 WIF bridge access for a NexusConnection.
type ESOBridgeSpec struct {
	// AllowedCallers lists same-namespace ServiceAccounts permitted to read secrets via the bridge.
	// Fail-closed: when empty, no caller is authorized.
	// +optional
	AllowedCallers []ESOBridgeCaller `json:"allowedCallers,omitempty"`

	// AllowedKeys restricts which secret keys callers may read via both list and single-key bridge endpoints.
	// Empty means all secrets in the Nexus service are permitted.
	// +optional
	AllowedKeys []string `json:"allowedKeys,omitempty"`
}

// NexusConnectionSpec defines the desired state of NexusConnection.
type NexusConnectionSpec struct {
	// Endpoint is the Nexus service HTTPS base URL (e.g. https://<slug>.westyx.dev).
	// Must match the operator's --allowed-endpoint-hosts allowlist.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:Pattern=`^https://`
	Endpoint string `json:"endpoint"`

	// Auth configures Nexus authentication (WIF or opt-in wxs_ API key Secret).
	Auth AuthSpec `json:"auth"`

	// ESOBridge configures optional ESO v1 WIF bridge callers and key allowlist.
	// +optional
	ESOBridge *ESOBridgeSpec `json:"esoBridge,omitempty"`
}

// NexusConnectionStatus defines the observed state of NexusConnection.
type NexusConnectionStatus struct {
	// Conditions represent the latest available observations of the connection's state.
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// ObservedGeneration is the most recent generation observed by the controller.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// MintedCallers is the number of ESO bridge caller token Secrets currently managed.
	// +optional
	MintedCallers int32 `json:"mintedCallers,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=nconn
// +kubebuilder:printcolumn:name="Endpoint",type=string,JSONPath=`.spec.endpoint`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// NexusConnection is a reusable same-namespace Nexus service connection and optional ESO bridge policy.
type NexusConnection struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   NexusConnectionSpec   `json:"spec,omitempty"`
	Status NexusConnectionStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// NexusConnectionList contains a list of NexusConnection.
type NexusConnectionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []NexusConnection `json:"items"`
}

func init() {
	SchemeBuilder.Register(&NexusConnection{}, &NexusConnectionList{})
}
