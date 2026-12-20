package controller_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/westyxdev/nexus-k8s-operator/api/v1alpha1"
	"github.com/westyxdev/nexus-k8s-operator/internal/controller"
)

// noWorkloadListClient simulates a cached controller-runtime client when RBAC grants only
// get+patch (no list/watch) on Deployments and StatefulSets. Any cached Get or List on
// those workload types fails with Forbidden, matching a failed informer startup.
type noWorkloadListClient struct {
	client.Client
	forbidCachedGet bool
	patchCalls      atomic.Int32
}

func (c *noWorkloadListClient) Get(
	ctx context.Context,
	key client.ObjectKey,
	obj client.Object,
	opts ...client.GetOption,
) error {
	if c.forbidCachedGet {
		if err := forbiddenWorkloadReadError(obj); err != nil {
			return err
		}
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *noWorkloadListClient) List(
	ctx context.Context,
	list client.ObjectList,
	opts ...client.ListOption,
) error {
	if err := forbiddenWorkloadListError(list); err != nil {
		return err
	}
	return c.Client.List(ctx, list, opts...)
}

func (c *noWorkloadListClient) Patch(
	ctx context.Context,
	obj client.Object,
	patch client.Patch,
	opts ...client.PatchOption,
) error {
	c.patchCalls.Add(1)
	return c.Client.Patch(ctx, obj, patch, opts...)
}

// uncachedNoListReader simulates mgr.GetAPIReader(): direct Get works, List on workloads is forbidden.
type uncachedNoListReader struct {
	client.Reader
	getCalls atomic.Int32
}

func (r *uncachedNoListReader) Get(
	ctx context.Context,
	key client.ObjectKey,
	obj client.Object,
	opts ...client.GetOption,
) error {
	r.getCalls.Add(1)
	return r.Reader.Get(ctx, key, obj, opts...)
}

func (r *uncachedNoListReader) List(
	ctx context.Context,
	list client.ObjectList,
	opts ...client.ListOption,
) error {
	if err := forbiddenWorkloadListError(list); err != nil {
		return err
	}
	return r.Reader.List(ctx, list, opts...)
}

func forbiddenWorkloadReadError(obj client.Object) error {
	switch obj.(type) {
	case *appsv1.Deployment:
		return apierrors.NewForbidden(
			schema.GroupResource{Group: "apps", Resource: "deployments"},
			"",
			errors.New("cluster-scope list/watch is forbidden by least-privilege RBAC"),
		)
	case *appsv1.StatefulSet:
		return apierrors.NewForbidden(
			schema.GroupResource{Group: "apps", Resource: "statefulsets"},
			"",
			errors.New("cluster-scope list/watch is forbidden by least-privilege RBAC"),
		)
	default:
		return nil
	}
}

func forbiddenWorkloadListError(list client.ObjectList) error {
	switch list.(type) {
	case *appsv1.DeploymentList:
		return apierrors.NewForbidden(
			schema.GroupResource{Group: "apps", Resource: "deployments"},
			"",
			errors.New("list deployments is forbidden by least-privilege RBAC"),
		)
	case *appsv1.StatefulSetList:
		return apierrors.NewForbidden(
			schema.GroupResource{Group: "apps", Resource: "statefulsets"},
			"",
			errors.New("list statefulsets is forbidden by least-privilege RBAC"),
		)
	default:
		return nil
	}
}

func newRolloutTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatalf("adding client-go scheme: %v", err)
	}
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatalf("adding v1alpha1 scheme: %v", err)
	}
	return s
}

func newTestDeployment(ns, name, initialHash string) *appsv1.Deployment {
	annotations := map[string]string{}
	if initialHash != "" {
		annotations[v1alpha1.SyncHashAnnotation] = initialHash
	}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
		},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app": name},
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      map[string]string{"app": name},
					Annotations: annotations,
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.27"}},
				},
			},
		},
	}
}

func newTestStatefulSet(ns, name, initialHash string) *appsv1.StatefulSet {
	annotations := map[string]string{}
	if initialHash != "" {
		annotations[v1alpha1.SyncHashAnnotation] = initialHash
	}
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
		},
		Spec: appsv1.StatefulSetSpec{
			ServiceName: name,
			Selector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app": name},
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      map[string]string{"app": name},
					Annotations: annotations,
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.27"}},
				},
			},
		},
	}
}

type rolloutTestCase struct {
	name           string
	workloadKind   string
	workloadName   string
	initialHash    string
	contentHash    string
	nilAPIReader   bool
	wantPatchCalls int32
	wantGetCalls   int32
	wantFinalHash  string
}

func newTestWorkload(ns, kind, name, initialHash string) client.Object {
	if kind == "Deployment" {
		return newTestDeployment(ns, name, initialHash)
	}
	return newTestStatefulSet(ns, name, initialHash)
}

func assertWorkloadSyncHash(
	t *testing.T,
	backing client.Client,
	kind string,
	key types.NamespacedName,
	wantHash string,
) {
	t.Helper()
	var gotHash string
	if kind == "Deployment" {
		var dep appsv1.Deployment
		if err := backing.Get(t.Context(), key, &dep); err != nil {
			t.Fatalf("reading updated Deployment: %v", err)
		}
		gotHash = dep.Spec.Template.Annotations[v1alpha1.SyncHashAnnotation]
	} else {
		var sts appsv1.StatefulSet
		if err := backing.Get(t.Context(), key, &sts); err != nil {
			t.Fatalf("reading updated StatefulSet: %v", err)
		}
		gotHash = sts.Spec.Template.Annotations[v1alpha1.SyncHashAnnotation]
	}
	if gotHash != wantHash {
		t.Errorf("%s sync-hash = %q, want %q", kind, gotHash, wantHash)
	}
}

func runRolloutTestCase(t *testing.T, ns string, tt rolloutTestCase) {
	t.Helper()

	s := newRolloutTestScheme(t)
	initObj := newTestWorkload(ns, tt.workloadKind, tt.workloadName, tt.initialHash)
	backing := fake.NewClientBuilder().WithScheme(s).WithObjects(initObj).Build()
	wrappedClient := &noWorkloadListClient{
		Client:          backing,
		forbidCachedGet: !tt.nilAPIReader,
	}
	uncachedReader := &uncachedNoListReader{Reader: backing}

	var apiReader client.Reader = uncachedReader
	if tt.nilAPIReader {
		apiReader = nil
	}

	rollout := &v1alpha1.RolloutSpec{
		Enabled: true,
		Workloads: []v1alpha1.RolloutWorkloadRef{
			{Kind: tt.workloadKind, Name: tt.workloadName},
		},
	}

	err := controller.TriggerRollouts(
		t.Context(),
		apiReader,
		wrappedClient,
		ns,
		rollout,
		tt.contentHash,
	)
	if err != nil {
		t.Fatalf("TriggerRollouts() unexpected error: %v", err)
	}

	if got := wrappedClient.patchCalls.Load(); got != tt.wantPatchCalls {
		t.Errorf("patch calls = %d, want %d", got, tt.wantPatchCalls)
	}
	if got := uncachedReader.getCalls.Load(); got != tt.wantGetCalls {
		t.Errorf("uncached APIReader get calls = %d, want %d", got, tt.wantGetCalls)
	}

	key := types.NamespacedName{Namespace: ns, Name: tt.workloadName}
	assertWorkloadSyncHash(
		t,
		backing,
		tt.workloadKind,
		key,
		tt.wantFinalHash,
	)
}

func TestTriggerRollouts(t *testing.T) {
	t.Parallel()

	const ns = "rollout-ns"

	tests := []rolloutTestCase{
		{
			name:           "Deployment hash changed triggers patch via uncached APIReader",
			workloadKind:   "Deployment",
			workloadName:   "api-deploy",
			initialHash:    "old-hash",
			contentHash:    "new-hash",
			wantPatchCalls: 1,
			wantGetCalls:   1,
			wantFinalHash:  "new-hash",
		},
		{
			name:           "Deployment unchanged hash is no-op",
			workloadKind:   "Deployment",
			workloadName:   "api-deploy",
			initialHash:    "same-hash",
			contentHash:    "same-hash",
			wantPatchCalls: 0,
			wantGetCalls:   1,
			wantFinalHash:  "same-hash",
		},
		{
			name:           "StatefulSet hash changed triggers patch via uncached APIReader",
			workloadKind:   "StatefulSet",
			workloadName:   "db-sts",
			initialHash:    "",
			contentHash:    "sts-hash-1",
			wantPatchCalls: 1,
			wantGetCalls:   1,
			wantFinalHash:  "sts-hash-1",
		},
		{
			name:           "StatefulSet unchanged hash is no-op",
			workloadKind:   "StatefulSet",
			workloadName:   "db-sts",
			initialHash:    "sts-hash-1",
			contentHash:    "sts-hash-1",
			wantPatchCalls: 0,
			wantGetCalls:   1,
			wantFinalHash:  "sts-hash-1",
		},
		{
			name:           "Fallback to client when APIReader is nil",
			workloadKind:   "Deployment",
			workloadName:   "fallback-deploy",
			initialHash:    "",
			contentHash:    "fallback-hash",
			nilAPIReader:   true,
			wantPatchCalls: 1,
			wantGetCalls:   0,
			wantFinalHash:  "fallback-hash",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runRolloutTestCase(t, ns, tt)
		})
	}
}
