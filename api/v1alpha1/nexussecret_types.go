package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ConnectionRef references a NexusConnection in the same namespace.
type ConnectionRef struct {
	// Name of the NexusConnection in the same namespace.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// TargetSecretSpec configures the Kubernetes Secret managed by a NexusSecret.
type TargetSecretSpec struct {
	// Name of the target Secret in the same namespace.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Type of the target Secret. Defaults to Opaque.
	// Restricted to safe workload secret types (never kubernetes.io/service-account-token).
	// +optional
	// +kubebuilder:default=Opaque
	// +kubebuilder:validation:Enum=Opaque;kubernetes.io/tls;kubernetes.io/dockerconfigjson;kubernetes.io/basic-auth;kubernetes.io/ssh-auth
	Type corev1.SecretType `json:"type,omitempty"`

	// Labels to merge onto the target Secret metadata.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Annotations to merge onto the target Secret metadata.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// Keys optionally restricts which Nexus secret keys are written to the Secret.
	// +optional
	Keys []string `json:"keys,omitempty"`

	// DecodeBase64Files decodes type=file secrets carrying metadata.encoding=base64 into raw bytes.
	// Defaults to true.
	// +optional
	// +kubebuilder:default=true
	DecodeBase64Files *bool `json:"decodeBase64Files,omitempty"`
}

// TargetConfigMapSpec configures the Kubernetes ConfigMap managed by a NexusSecret.
type TargetConfigMapSpec struct {
	// Name of the target ConfigMap in the same namespace.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Labels to merge onto the target ConfigMap metadata.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Annotations to merge onto the target ConfigMap metadata.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// Keys optionally restricts which Nexus config keys are written to the ConfigMap.
	// +optional
	Keys []string `json:"keys,omitempty"`
}

// RolloutWorkloadRef identifies a same-namespace Deployment or StatefulSet to roll on content hash change.
type RolloutWorkloadRef struct {
	// Kind of the workload (Deployment or StatefulSet).
	// +kubebuilder:validation:Enum=Deployment;StatefulSet
	Kind string `json:"kind"`

	// Name of the workload in the same namespace.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// RolloutSpec configures optional pod-template annotation rollout triggers on content change.
type RolloutSpec struct {
	// Enabled turns on rollout annotation patching when the synced content hash changes.
	Enabled bool `json:"enabled"`

	// Workloads lists same-namespace Deployments or StatefulSets to patch.
	// +optional
	Workloads []RolloutWorkloadRef `json:"workloads,omitempty"`
}

// NexusSecretSpec defines the desired state of NexusSecret.
type NexusSecretSpec struct {
	// ConnectionRef references a same-namespace NexusConnection.
	// Mutually exclusive with inline Endpoint and Auth.
	// +optional
	ConnectionRef *ConnectionRef `json:"connectionRef,omitempty"`

	// Endpoint is an inline Nexus service HTTPS base URL used when ConnectionRef is omitted.
	// +optional
	// +kubebuilder:validation:Pattern=`^https://`
	Endpoint string `json:"endpoint,omitempty"`

	// Auth is an inline authentication spec used when ConnectionRef is omitted.
	// +optional
	Auth *AuthSpec `json:"auth,omitempty"`

	// RefreshInterval controls polling cadence and SSE fallback cadence.
	// Defaults to 5m; minimum 30s.
	// +optional
	RefreshInterval *metav1.Duration `json:"refreshInterval,omitempty"`

	// SSEEnabled enables live invalidation via GET /v1/stream with automatic ETag polling fallback.
	// Defaults to true.
	// +optional
	// +kubebuilder:default=true
	SSEEnabled *bool `json:"sseEnabled,omitempty"`

	// TargetSecret configures the synced Kubernetes Secret.
	// At least one of TargetSecret or TargetConfigMap must be specified.
	// +optional
	TargetSecret *TargetSecretSpec `json:"targetSecret,omitempty"`

	// TargetConfigMap configures the synced Kubernetes ConfigMap.
	// At least one of TargetSecret or TargetConfigMap must be specified.
	// +optional
	TargetConfigMap *TargetConfigMapSpec `json:"targetConfigMap,omitempty"`

	// Rollout optionally patches workload pod templates when synced content changes.
	// +optional
	Rollout *RolloutSpec `json:"rollout,omitempty"`
}

// NexusSecretStatus defines the observed state of NexusSecret.
type NexusSecretStatus struct {
	// Conditions represent the latest available observations of the NexusSecret's state.
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// ObservedGeneration is the most recent generation observed by the controller.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// LastSyncedAt is the timestamp of the last successful sync with Nexus.
	// +optional
	LastSyncedAt *metav1.Time `json:"lastSyncedAt,omitempty"`

	// ETag is the last ETag returned by Nexus GET /v1/sync.
	// +optional
	ETag string `json:"etag,omitempty"`

	// SyncedSecretCount is the number of secret keys written to the target Secret.
	// +optional
	SyncedSecretCount int32 `json:"syncedSecretCount,omitempty"`

	// SyncedConfigCount is the number of config keys written to the target ConfigMap.
	// +optional
	SyncedConfigCount int32 `json:"syncedConfigCount,omitempty"`

	// ContentHash is the SHA-256 hex digest of the rendered target Secret and ConfigMap payloads.
	// +optional
	ContentHash string `json:"contentHash,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=nsec
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Secrets",type=integer,JSONPath=`.status.syncedSecretCount`
// +kubebuilder:printcolumn:name="Configs",type=integer,JSONPath=`.status.syncedConfigCount`
// +kubebuilder:printcolumn:name="LastSynced",type=date,JSONPath=`.status.lastSyncedAt`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// NexusSecret declaratively synchronizes Nexus secrets and configs into Kubernetes Secrets and ConfigMaps.
type NexusSecret struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   NexusSecretSpec   `json:"spec,omitempty"`
	Status NexusSecretStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// NexusSecretList contains a list of NexusSecret.
type NexusSecretList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []NexusSecret `json:"items"`
}

func init() {
	SchemeBuilder.Register(&NexusSecret{}, &NexusSecretList{})
}
