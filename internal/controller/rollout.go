package controller

import (
	"context"
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/westyxdev/nexus-k8s-operator/api/v1alpha1"
)

// TriggerRollouts patches same-namespace Deployments and StatefulSets with nexus.westyx.dev/sync-hash
// only when their current annotation differs from contentHash.
// Reads use apiReader (uncached) when non-nil to stay within least-privilege get/patch RBAC.
func TriggerRollouts(
	ctx context.Context,
	apiReader client.Reader,
	c client.Client,
	namespace string,
	rollout *v1alpha1.RolloutSpec,
	contentHash string,
) error {
	if rollout == nil || !rollout.Enabled || len(rollout.Workloads) == 0 || contentHash == "" {
		return nil
	}

	reader := apiReader
	if reader == nil {
		reader = c
	}

	for _, ref := range rollout.Workloads {
		key := types.NamespacedName{Namespace: namespace, Name: ref.Name}
		switch ref.Kind {
		case "Deployment":
			err := patchDeploymentHash(
				ctx,
				reader,
				c,
				key,
				contentHash,
			)
			if err != nil {
				return err
			}
		case "StatefulSet":
			err := patchStatefulSetHash(
				ctx,
				reader,
				c,
				key,
				contentHash,
			)
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported rollout workload kind %q", ref.Kind)
		}
	}
	return nil
}

func patchDeploymentHash(
	ctx context.Context,
	reader client.Reader,
	c client.Client,
	key types.NamespacedName,
	contentHash string,
) error {
	var dep appsv1.Deployment
	if err := reader.Get(ctx, key, &dep); err != nil {
		return fmt.Errorf("getting Deployment %s/%s: %w", key.Namespace, key.Name, err)
	}
	if dep.Spec.Template.Annotations[v1alpha1.SyncHashAnnotation] == contentHash {
		return nil
	}

	orig := dep.DeepCopy()
	if dep.Spec.Template.Annotations == nil {
		dep.Spec.Template.Annotations = map[string]string{}
	}
	dep.Spec.Template.Annotations[v1alpha1.SyncHashAnnotation] = contentHash

	if err := c.Patch(ctx, &dep, client.MergeFrom(orig)); err != nil {
		return fmt.Errorf("patching Deployment %s/%s rollout hash: %w", key.Namespace, key.Name, err)
	}
	return nil
}

func patchStatefulSetHash(
	ctx context.Context,
	reader client.Reader,
	c client.Client,
	key types.NamespacedName,
	contentHash string,
) error {
	var sts appsv1.StatefulSet
	if err := reader.Get(ctx, key, &sts); err != nil {
		return fmt.Errorf("getting StatefulSet %s/%s: %w", key.Namespace, key.Name, err)
	}
	if sts.Spec.Template.Annotations[v1alpha1.SyncHashAnnotation] == contentHash {
		return nil
	}

	orig := sts.DeepCopy()
	if sts.Spec.Template.Annotations == nil {
		sts.Spec.Template.Annotations = map[string]string{}
	}
	sts.Spec.Template.Annotations[v1alpha1.SyncHashAnnotation] = contentHash

	if err := c.Patch(ctx, &sts, client.MergeFrom(orig)); err != nil {
		return fmt.Errorf("patching StatefulSet %s/%s rollout hash: %w", key.Namespace, key.Name, err)
	}
	return nil
}
