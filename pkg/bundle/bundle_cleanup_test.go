/*
Copyright 2026 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package bundle

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	coreapplyconfig "k8s.io/client-go/applyconfigurations/core/v1"
	"k8s.io/client-go/tools/events"
	"k8s.io/klog/v2/ktesting"
	fakeclock "k8s.io/utils/clock/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	trustapi "github.com/cert-manager/trust-manager/pkg/apis/trust/v1alpha1"
	"github.com/cert-manager/trust-manager/pkg/bundle/controller"
	"github.com/cert-manager/trust-manager/pkg/bundle/internal/source"
	"github.com/cert-manager/trust-manager/pkg/bundle/internal/target"
	"github.com/cert-manager/trust-manager/test"
	"github.com/cert-manager/trust-manager/test/dummy"
)

// namespaceTerminatingError mimics the error the API server returns when
// creating content in a namespace that is being deleted.
func namespaceTerminatingError(namespace string) error {
	err := apierrors.NewForbidden(
		schema.GroupResource{Resource: "configmaps"}, "test-bundle",
		fmt.Errorf("unable to create new content in namespace %s because it is being terminated", namespace),
	)
	err.ErrStatus.Details.Causes = append(err.ErrStatus.Details.Causes, metav1.StatusCause{
		Type:    corev1.NamespaceTerminatingCause,
		Message: fmt.Sprintf("namespace %s is being terminated", namespace),
		Field:   "metadata.namespace",
	})
	return err
}

// Test_Reconcile_CleanupTargetError checks how reconcileBundle handles an
// error from cleaning up a target in a namespace that no longer matches the
// Bundle. Targets in namespaces that still match must always be applied.
func Test_Reconcile_CleanupTargetError(t *testing.T) {
	tests := map[string]struct {
		cleanupErr error
		expRetry   bool
	}{
		// A real failure must not be reported as a successful sync, and must be
		// returned as an error so that controller-runtime retries the Bundle.
		"admission denial is reported and retried": {
			cleanupErr: errors.New("target update denied"),
			expRetry:   true,
		},
		// The target or its namespace is already going away, so there is
		// nothing to retry.
		"target not found is ignored": {
			cleanupErr: apierrors.NewNotFound(schema.GroupResource{Resource: "configmaps"}, "test-bundle"),
			expRetry:   false,
		},
		"namespace terminating is ignored": {
			cleanupErr: namespaceTerminatingError("ns-stale"),
			expRetry:   false,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			statusPatch, applied, warning, err := runCleanupFailure(t, tt.cleanupErr)

			// The matching namespace must still be synced.
			assert.Equal(t, []string{"ns-match"}, applied)
			require.NotNil(t, statusPatch)
			require.Len(t, statusPatch.Conditions, 1)
			cond := statusPatch.Conditions[0]
			assert.Equal(t, trustapi.BundleConditionSynced, cond.Type)
			assert.Equal(t, int64(2), cond.ObservedGeneration)

			if tt.expRetry {
				require.ErrorIs(t, err, tt.cleanupErr)
				assert.Equal(t, metav1.ConditionFalse, cond.Status)
				assert.Equal(t, "CleanupTargetFailed", cond.Reason)
				assert.Contains(t, cond.Message, "ns-stale")
				assert.Contains(t, warning, "Warning CleanupTargetFailed")
				assert.Contains(t, warning, "ns-stale")
				return
			}

			require.NoError(t, err)
			assert.Equal(t, metav1.ConditionTrue, cond.Status)
			assert.Equal(t, "Synced", cond.Reason)
			assert.Empty(t, warning)
		})
	}
}

// runCleanupFailure reconciles a Bundle that selects "ns-match" and has a
// leftover target in "ns-stale", where the cleanup patch fails with cleanupErr.
// It returns the status patch, the namespaces that were patched successfully,
// the last Warning event, and the reconcile error.
func runCleanupFailure(t *testing.T, cleanupErr error) (*trustapi.BundleStatus, []string, string, error) {
	t.Helper()

	const (
		trustNamespace = "trust-namespace"
		bundleName     = "test-bundle"
		targetKey      = "target-key"
		generation     = int64(2)
	)

	testBundle := &trustapi.Bundle{
		TypeMeta: metav1.TypeMeta{Kind: "Bundle", APIVersion: "trust.cert-manager.io/v1alpha1"},
		ObjectMeta: metav1.ObjectMeta{
			Name:            bundleName,
			Generation:      generation,
			UID:             "123",
			ResourceVersion: "1000",
		},
		Spec: trustapi.BundleSpec{
			Sources: []trustapi.BundleSource{{InLine: dummy.TestCertificate3}},
			Target: trustapi.BundleTarget{
				ConfigMap:         &trustapi.TargetTemplate{Key: targetKey},
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
			},
		},
	}

	namespaces := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: trustNamespace}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-match", Labels: map[string]string{"foo": "bar"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-stale"}},
	}

	// Target left over in a namespace that no longer matches the selector.
	staleTarget := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ns-stale",
			Name:      bundleName,
			Labels:    map[string]string{trustapi.BundleLabelKey: bundleName},
			OwnerReferences: []metav1.OwnerReference{
				*metav1.NewControllerRef(testBundle, trustapi.SchemeGroupVersion.WithKind(trustapi.BundleKind)),
			},
		},
		Data: map[string]string{targetKey: dummy.TestCertificate3},
	}

	existingBundle := testBundle.DeepCopy()
	existingBundle.Status.Conditions = []metav1.Condition{{
		Type:               trustapi.BundleConditionSynced,
		Status:             metav1.ConditionTrue,
		Reason:             "Synced",
		Message:            "Successfully synced Bundle to namespaces that match this label selector: foo=bar",
		ObservedGeneration: generation - 1,
	}}

	fakeClient := fake.NewClientBuilder().
		WithScheme(test.Scheme).
		WithReturnManagedFields().
		WithObjects(append(namespaces, staleTarget, existingBundle)...).
		WithStatusSubresource(existingBundle).
		Build()

	fakeRecorder := events.NewFakeRecorder(10)

	var (
		mu      sync.Mutex
		applied []string
	)

	opts := controller.Options{Namespace: trustNamespace}
	b := &bundle{
		client:        fakeClient,
		recorder:      fakeRecorder,
		clock:         fakeclock.NewFakeClock(time.Date(2021, 1, 1, 1, 0, 0, 0, time.UTC)),
		Options:       opts,
		bundleBuilder: &source.BundleBuilder{Reader: fakeClient, Options: opts},
		targetReconciler: &target.Reconciler{
			Client: fakeClient,
			Cache:  fakeClient,
			PatchResourceOverwrite: func(_ context.Context, obj any) error {
				cm, ok := obj.(*coreapplyconfig.ConfigMapApplyConfiguration)
				if !ok {
					return fmt.Errorf("unexpected patch type %T", obj)
				}
				if *cm.Namespace == "ns-stale" {
					return cleanupErr
				}
				mu.Lock()
				defer mu.Unlock()
				applied = append(applied, *cm.Namespace)
				return nil
			},
		},
	}

	_, ctx := ktesting.NewTestContext(t)
	statusPatch, err := b.reconcileBundle(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: bundleName}})

	var warning string
	for len(fakeRecorder.Events) > 0 {
		if e := <-fakeRecorder.Events; strings.HasPrefix(e, corev1.EventTypeWarning) {
			warning = e
		}
	}

	return statusPatch, applied, warning, err
}
