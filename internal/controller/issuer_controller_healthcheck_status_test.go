/*
Copyright © 2026 Keyfactor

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

package controller

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	commandissuer "github.com/Keyfactor/command-cert-manager-issuer/api/v1alpha1"
	"github.com/Keyfactor/command-cert-manager-issuer/internal/command"
	logrtesting "github.com/go-logr/logr/testing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// These tests cover the contents of the Ready condition message when a healthcheck fails.
//
// Background: the Ready condition message used to embed the raw error returned by the healthcheck,
// which includes the response body from Command. If that body differs between attempts (e.g. it
// carries a unique request / correlation ID), every failed attempt is a real status write. The
// resulting watch event requeues the issuer immediately and bypasses controller-runtime's
// exponential backoff, producing a reconcile loop of roughly one run per second for the duration
// of an outage.
//
// Expected behavior:
//   - Healthcheck failures (builder, check, metadata lookup) set a static Ready message that does
//     not include upstream error text and points the user to the controller logs.
//   - The returned error is unchanged, so the full detail is still logged by controller-runtime
//     and the requeue/backoff behavior is unchanged.
//   - Deterministic configuration errors keep their descriptive message.

// This tiny fixture allows a test to change the failure between reconcile runs.
type scriptedHealthChecker struct {
	builderErr  error
	checkErr    error
	metadataErr error
}

func (s *scriptedHealthChecker) builder() command.HealthCheckerBuilder {
	return func(context.Context, *command.Config) (command.HealthChecker, error) {
		return s, s.builderErr
	}
}

func (s *scriptedHealthChecker) Check(context.Context) error { return s.checkErr }

func (s *scriptedHealthChecker) CommandSupportsMetadata() (bool, error) {
	return false, s.metadataErr
}

const (
	// a marker for upstream errors from Command that we should not include in the status message.
	upstreamMarker = "UPSTREAM-BODY-MARKER"
	// an expected substring expected to be in the error message to point users to the controller logs.
	logsHint = "logs"
)

func newHealthCheckStatusTestEnv(t *testing.T, checker *scriptedHealthChecker) (*IssuerReconciler, client.Client, types.NamespacedName) {
	t.Helper()

	name := types.NamespacedName{Namespace: "ns1", Name: "issuer1"}

	all := []client.Object{
		&commandissuer.Issuer{
			ObjectMeta: metav1.ObjectMeta{Name: name.Name, Namespace: name.Namespace},
			Spec:       commandissuer.IssuerSpec{SecretName: "issuer1-credentials"},
		},
		&corev1.Secret{
			Type:       corev1.SecretTypeBasicAuth,
			ObjectMeta: metav1.ObjectMeta{Name: "issuer1-credentials", Namespace: name.Namespace},
			Data: map[string][]byte{
				corev1.BasicAuthUsernameKey: []byte("username"),
				corev1.BasicAuthPasswordKey: []byte("password"),
			},
		},
	}

	scheme := runtime.NewScheme()
	require.NoError(t, commandissuer.AddToScheme(scheme))
	require.NoError(t, corev1.AddToScheme(scheme))

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(all...).
		WithStatusSubresource(&commandissuer.Issuer{}).
		Build()

	r := &IssuerReconciler{
		Kind:                              "Issuer",
		Client:                            fakeClient,
		Scheme:                            scheme,
		HealthCheckerBuilder:              checker.builder(),
		SecretAccessGrantedAtClusterLevel: true,
		DefaultHealthCheckInterval:        defaultHealthcheckInterval,
	}
	return r, fakeClient, name
}

func reconcileOnce(t *testing.T, r *IssuerReconciler, name types.NamespacedName) (ctrl.Result, error) {
	t.Helper()
	return r.Reconcile(
		ctrl.LoggerInto(t.Context(), logrtesting.NewTestLogger(t)),
		reconcile.Request{NamespacedName: name},
	)
}

func getCondition(t *testing.T, c client.Client, name types.NamespacedName, condType commandissuer.IssuerConditionType) commandissuer.IssuerCondition {
	t.Helper()
	issuer := &commandissuer.Issuer{}
	require.NoError(t, c.Get(t.Context(), name, issuer))
	for _, cond := range issuer.Status.Conditions {
		if cond.Type == condType {
			return cond
		}
	}
	require.Failf(t, "condition not found", "condition %q not found on issuer", condType)
	return commandissuer.IssuerCondition{}
}

// Rewrites every condition's LastTransitionTime to a fixed time in the past,
// so a test can detect a condition status flip on the next reconcile.
func ageConditionTransitionTimes(t *testing.T, c client.Client, name types.NamespacedName) {
	t.Helper()
	issuer := &commandissuer.Issuer{}
	require.NoError(t, c.Get(t.Context(), name, issuer))

	aged := metav1.NewTime(time.Now().Add(-time.Hour).Truncate(time.Second))
	for i := range issuer.Status.Conditions {
		issuer.Status.Conditions[i].LastTransitionTime = &aged
	}
	require.NoError(t, c.Status().Update(t.Context(), issuer))
}

// TestIssuerReconcileHealthCheckFailureMessage verifies that no upstream error text reaches the
// Ready condition for any kind of healthcheck failure, while the returned error keeps the detail.
func TestIssuerReconcileHealthCheckFailureMessage(t *testing.T) {
	httpCode := "503"
	upstreamErr := fmt.Errorf(
		"failed to authenticate, received status code %s from Keyfactor Command: {\"requestId\":\"%s-1234\"}",
		httpCode,
		upstreamMarker,
	)

	tests := map[string]struct {
		checker     *scriptedHealthChecker
		expectedErr error
	}{
		"check-failure": {
			checker:     &scriptedHealthChecker{checkErr: fmt.Errorf("failed to check status of connected Command instance: %w", upstreamErr)},
			expectedErr: errHealthCheckerCheck,
		},
		"builder-failure": {
			checker:     &scriptedHealthChecker{builderErr: upstreamErr},
			expectedErr: errHealthCheckerBuilder,
		},
		"metadata-lookup-failure": {
			checker:     &scriptedHealthChecker{metadataErr: fmt.Errorf("failed to fetch metadata fields from connected Command instance: %w", upstreamErr)},
			expectedErr: errHealthCheckerCheck,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			r, c, nn := newHealthCheckStatusTestEnv(t, tc.checker)

			result, err := reconcileOnce(t, r, nn)

			// The returned error is unchanged: classified, still carrying the upstream detail so
			// controller-runtime logs it, and no RequeueAfter so the backoff behavior is unchanged.
			assertErrorIs(t, tc.expectedErr, err)
			assert.Contains(t, err.Error(), upstreamMarker, "the returned error must retain the upstream detail for logging")
			assert.Equal(t, ctrl.Result{}, result)

			condition := getCondition(t, c, nn, commandissuer.IssuerConditionReady)
			assert.Equal(t, commandissuer.ConditionFalse, condition.Status)
			assert.NotEmpty(t, condition.Message, "the Ready message must still say something")
			assert.NotContains(t, condition.Message, upstreamMarker, "upstream error text must not appear in the Ready message")
			assert.NotContains(t, condition.Message, httpCode, "status codes are intentionally not reported")
			assert.Contains(t, strings.ToLower(condition.Message), logsHint, "the Ready message must point the user to the controller logs")
		})
	}
}

func TestIssuerReconcileHealthCheckFailureMessageIsStable(t *testing.T) {
	// These test cases simulate consecutive health check failures with varying upstream details.
	// Reconciliation should produce a stable status message despite the varying upstream details, ensuring
	// that the status update is a no-op and does not retrigger a reconcile.
	tests := map[string]func(checker *scriptedHealthChecker, attempt int){
		"check-failure": func(s *scriptedHealthChecker, attempt int) {
			s.checkErr = fmt.Errorf("failed to check status of connected Command instance: status 500, request id %d-%s", attempt, upstreamMarker)
		},
		"builder-failure": func(s *scriptedHealthChecker, attempt int) {
			s.builderErr = fmt.Errorf("failed to create new Command API client: request id %d-%s", attempt, upstreamMarker)
		},
		"metadata-lookup-failure": func(s *scriptedHealthChecker, attempt int) {
			s.metadataErr = fmt.Errorf("failed to fetch metadata fields from connected Command instance: request id %d-%s", attempt, upstreamMarker)
		},
	}

	for name, setFailure := range tests {
		t.Run(name, func(t *testing.T) {
			checker := &scriptedHealthChecker{}
			r, c, nn := newHealthCheckStatusTestEnv(t, checker)

			// Apply the failure for the first attempt and reconcile to establish the baseline status.
			// Stamp the LastTransitionTime so future reconciliation attempts can detect any real status flips.
			setFailure(checker, 1)
			_, err := reconcileOnce(t, r, nn)
			require.Error(t, err)
			ageConditionTransitionTimes(t, c, nn)

			baseline := &commandissuer.Issuer{}
			require.NoError(t, c.Get(t.Context(), nn, baseline))

			for attempt := 2; attempt <= 3; attempt++ {
				setFailure(checker, attempt)

				_, err := reconcileOnce(t, r, nn)
				require.Error(t, err)

				current := &commandissuer.Issuer{}
				require.NoError(t, c.Get(t.Context(), nn, current))

				// Compared in full, including LastTransitionTime, Reason and Message. Any difference
				// is a real write to the status subresource.
				assert.Equal(t, baseline.Status, current.Status, "status changed on failed attempt %d", attempt)
			}
		})
	}
}

func TestIssuerReconcileHealthCheckRecovery(t *testing.T) {
	checker := &scriptedHealthChecker{checkErr: fmt.Errorf("whoops %s", upstreamMarker)}
	r, c, nn := newHealthCheckStatusTestEnv(t, checker)

	// Initial reconcile should fail due to the scripted health check error
	_, err := reconcileOnce(t, r, nn)
	require.Error(t, err)
	failed := getCondition(t, c, nn, commandissuer.IssuerConditionReady)
	require.Equal(t, commandissuer.ConditionFalse, failed.Status)

	checker.checkErr = nil

	// Reconcile again after clearing the health check error to verify recovery
	result, err := reconcileOnce(t, r, nn)
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{RequeueAfter: defaultHealthcheckInterval}, result)
	ready := getCondition(t, c, nn, commandissuer.IssuerConditionReady)
	assert.Equal(t, commandissuer.ConditionTrue, ready.Status)

	// Verify that the Ready condition message indicates a successful health check
	assert.Equal(t, "Health check succeeded", ready.Message)
	assert.NotContains(t, ready.Message, upstreamMarker)

	// Recovery must also report the metadata support condition. The scripted checker reports
	// that the metadata fields are not defined.
	metadata := getCondition(t, c, nn, commandissuer.IssuerConditionSupportsMetadata)
	assert.Equal(t, commandissuer.ConditionFalse, metadata.Status)
}

// While healthcheck failures should be sanitized, configuration errors
// should still be visible on the Ready condition as they provide actionable
// guidance on how to correct the invalid configuration.
func TestIssuerReconcileConfigurationErrorsKeepDescriptiveMessage(t *testing.T) {
	t.Run("missing-secret", func(t *testing.T) {
		checker := &scriptedHealthChecker{}
		r, c, nn := newHealthCheckStatusTestEnv(t, checker)

		// Point the issuer at a Secret that does not exist.
		issuer := &commandissuer.Issuer{}
		require.NoError(t, c.Get(t.Context(), nn, issuer))
		issuer.Spec.SecretName = "does-not-exist"
		require.NoError(t, c.Update(t.Context(), issuer))

		_, err := reconcileOnce(t, r, nn)
		assertErrorIs(t, errGetAuthSecret, err)

		ready := getCondition(t, c, nn, commandissuer.IssuerConditionReady)
		assert.Equal(t, commandissuer.ConditionFalse, ready.Status)
		assert.Contains(t, ready.Message, errGetAuthSecret.Error())
		assert.Contains(t, ready.Message, "does-not-exist")
	})

	t.Run("invalid-healthcheck-interval", func(t *testing.T) {
		checker := &scriptedHealthChecker{}
		r, c, nn := newHealthCheckStatusTestEnv(t, checker)

		issuer := &commandissuer.Issuer{}
		require.NoError(t, c.Get(t.Context(), nn, issuer))
		issuer.Spec.HealthCheck = &commandissuer.HealthCheckConfig{
			Enabled:  true,
			Interval: &metav1.Duration{Duration: 1},
		}
		require.NoError(t, c.Update(t.Context(), issuer))

		_, err := reconcileOnce(t, r, nn)
		require.NoError(t, err)

		ready := getCondition(t, c, nn, commandissuer.IssuerConditionReady)
		assert.Equal(t, commandissuer.ConditionFalse, ready.Status)
		assert.Contains(t, ready.Message, "must be greater than or equal to '30s'")
	})
}
