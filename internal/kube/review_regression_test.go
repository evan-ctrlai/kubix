package kube

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/core"
)

func TestReviewSensitiveSelectorsRedactedInObservationQueryAndNotLeaked(t *testing.T) {
	t.Run("Service selector secret redacted in both details.selector and Observation.Query without double-counting", func(t *testing.T) {
		const rawSecret = "demo-secret-svc-991"
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "payments", Namespace: "apps", UID: "svc-tok-1", ResourceVersion: "1"},
			Spec: corev1.ServiceSpec{
				Type:      corev1.ServiceTypeClusterIP,
				ClusterIP: "10.96.1.2",
				Selector:  map[string]string{"app": "payments", "token": rawSecret},
			},
		}
		var sawRawListSelector string
		api := fake.NewClientset(svc)
		api.PrependReactor("list", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
			if la, ok := action.(ktesting.ListAction); ok {
				sawRawListSelector = la.GetListRestrictions().Labels.String()
			}
			return false, nil, nil
		})

		inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "payments", UID: "svc-tok-1"}, "", nil)
		if !strings.Contains(sawRawListSelector, "token="+rawSecret) {
			t.Fatalf("expected raw label selector passed to Kubernetes ListOptions, got %q", sawRawListSelector)
		}
		if inv.Redactions.SensitiveKeysRedacted != 1 || inv.Redactions.SecretsRedacted != 0 {
			t.Fatalf("expected exact-once SensitiveKeysRedacted=1 SecretsRedacted=0, got %+v", inv.Redactions)
		}
		b := bundle.Build(inv, "0.3.0-test", false)
		rawJSON, err := bundle.RenderJSON(b)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawJSON), rawSecret) {
			t.Fatalf("raw selector secret leaked into kubix.bundle/v1 JSON:\n%s", string(rawJSON))
		}
		podObs := findObservation(t, b.Investigation, "Selector-matched Pods")
		if !strings.Contains(podObs.Query, "token=[REDACTED]") {
			t.Fatalf("expected redacted selector in Observation.Query, got %q", podObs.Query)
		}
	})

	t.Run("Deployment MatchLabels and MatchExpressions secrets scrubbed in Observation.Query while preserving ListOptions", func(t *testing.T) {
		const rawLabelSecret = "label-secret-882"
		const rawExprSecret1 = "expr-secret-one"
		const rawExprSecret2 = "expr-secret-two"
		replicas := int32(1)
		sel := &metav1.LabelSelector{
			MatchLabels: map[string]string{"app": "api", "api_key": rawLabelSecret},
			MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: "token", Operator: metav1.LabelSelectorOpIn, Values: []string{rawExprSecret1, rawExprSecret2}},
				{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"backend"}},
			},
		}
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "apps", UID: "dep-sel-1", Generation: 1, ResourceVersion: "1"},
			Spec:       appsv1.DeploymentSpec{Replicas: &replicas, Selector: sel},
			Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1},
		}
		rs := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Name: "api-rs1", Namespace: "apps", UID: "rs-sel-1", ResourceVersion: "1",
				Labels:          map[string]string{"app": "api", "api_key": rawLabelSecret, "token": rawExprSecret1, "tier": "backend"},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "api", UID: "dep-sel-1", Controller: ptr(true)}},
			},
			Spec: appsv1.ReplicaSetSpec{Replicas: &replicas, Selector: sel},
		}
		var sawRSListSelector, sawPodListSelector string
		api := fake.NewClientset(dep, rs)
		api.PrependReactor("list", "replicasets", func(action ktesting.Action) (bool, runtime.Object, error) {
			if la, ok := action.(ktesting.ListAction); ok {
				sawRSListSelector = la.GetListRestrictions().Labels.String()
			}
			return false, nil, nil
		})
		api.PrependReactor("list", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
			if la, ok := action.(ktesting.ListAction); ok {
				sawPodListSelector = la.GetListRestrictions().Labels.String()
			}
			return false, nil, nil
		})

		inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "deployments", Namespace: "apps", Name: "api", UID: "dep-sel-1"}, "", nil)
		if !strings.Contains(sawRSListSelector, rawExprSecret1) || !strings.Contains(sawPodListSelector, rawLabelSecret) {
			t.Fatalf("expected raw selector in API ListOptions: rs=%q pod=%q", sawRSListSelector, sawPodListSelector)
		}
		b := bundle.Build(inv, "0.3.0-test", false)
		rawJSON, err := bundle.RenderJSON(b)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{rawLabelSecret, rawExprSecret1, rawExprSecret2} {
			if strings.Contains(string(rawJSON), secret) {
				t.Fatalf("raw MatchLabels/MatchExpressions secret %q leaked into bundle JSON", secret)
			}
		}
		rsObs := findObservation(t, b.Investigation, "Owned ReplicaSets")
		if !strings.Contains(rsObs.Query, "api_key=[REDACTED]") || !strings.Contains(rsObs.Query, "token in ([REDACTED])") {
			t.Fatalf("expected redacted MatchLabels and MatchExpressions in Observation.Query, got %q", rsObs.Query)
		}
	})

	t.Run("captureSession.add redacts Title/Query/Notes while preserving previous=true|false for LogStream", func(t *testing.T) {
		c, cancel := newCaptureSession(NewWithClient(fake.NewClientset(), "ctx", "apps"), context.Background(), "pod", "apps", core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "p", UID: "u"}, 5, nil)
		defer cancel()
		c.add(core.Observation{
			Title:  "Previous logs \x1b[31msecret=abc123",
			Source: "kubernetes/pods/log",
			Query:  "GET pod/log namespace=apps name=p uid=u container=app previous=true tail_lines=100",
			Notes:  []string{"note token=xyz789 \x1b[0m"},
			State:  "sampled",
			Format: "log",
		})
		c.add(core.Observation{
			Title:  "Current logs",
			Source: "kubernetes/pods/log",
			Query:  "GET pod/log namespace=apps name=p uid=u container=app previous=false tail_lines=100",
			State:  "sampled",
			Format: "log",
		})
		if got := bundle.LogStream(c.caseData.Observations[0]); got != "previous" {
			t.Fatalf("expected LogStream=previous after Query redaction, got %q (query=%q)", got, c.caseData.Observations[0].Query)
		}
		if got := bundle.LogStream(c.caseData.Observations[1]); got != "current" {
			t.Fatalf("expected LogStream=current after Query redaction, got %q", got)
		}
		if strings.Contains(c.caseData.Observations[0].Title, "abc123") || strings.Contains(c.caseData.Observations[0].Notes[0], "xyz789") {
			t.Fatalf("Title or Notes not redacted by captureSession.add: %+v", c.caseData.Observations[0])
		}
	})
}

func TestReviewCompletedJobWithRealSucceededPodAndSampledPodReadiness(t *testing.T) {
	t.Run("completed Job with real PodSucceeded (Ready: false, 0 restarts) child Pod stays healthy", func(t *testing.T) {
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Name: "nightly-etl", Namespace: "batch", UID: "job-uid-1", ResourceVersion: "2"},
			Spec:       batchv1.JobSpec{Completions: ptr(int32(1)), Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"job-name": "nightly-etl"}}},
			Status: batchv1.JobStatus{
				Succeeded:  1,
				Conditions: []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}},
			},
		}
		succeededPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "nightly-etl-abcde", Namespace: "batch", UID: "pod-succ-1",
				Labels:          map[string]string{"job-name": "nightly-etl"},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: "nightly-etl", UID: "job-uid-1", Controller: ptr(true)}},
			},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "etl", Image: "etl:1.0"}}},
			Status: corev1.PodStatus{
				Phase: corev1.PodSucceeded,
				Conditions: []corev1.PodCondition{
					{Type: corev1.PodReady, Status: corev1.ConditionFalse, Reason: "PodCompleted"},
				},
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: "etl", Ready: false, RestartCount: 0,
					State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "Completed", ExitCode: 0}},
				}},
			},
		}
		api := fake.NewClientset(job, succeededPod)
		inv := NewWithClient(api, "prod", "batch").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "jobs", Namespace: "batch", Name: "nightly-etl", UID: "job-uid-1"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		if !bundle.IsHealthyCapture(b.Investigation) {
			t.Fatalf("completed Job with real PodSucceeded (Ready: false) child Pod must be healthy:\n%s", b.SummaryMarkdown)
		}
		if !strings.Contains(b.SummaryMarkdown, "was observed **Complete** with 0 failed attempts at capture time") {
			t.Fatalf("completed Job lost R03 healthy wording:\n%s", b.SummaryMarkdown)
		}
	})

	t.Run("OnFailure Job Pod that restarted before PodSucceeded is flagged as unhealthy", func(t *testing.T) {
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Name: "flaky-etl", Namespace: "batch", UID: "job-uid-2", ResourceVersion: "2"},
			Spec:       batchv1.JobSpec{Completions: ptr(int32(1)), Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"job-name": "flaky-etl"}}},
			Status: batchv1.JobStatus{
				Succeeded:  1,
				Conditions: []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}},
			},
		}
		restartedSucceededPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "flaky-etl-abcde", Namespace: "batch", UID: "pod-succ-2",
				Labels:          map[string]string{"job-name": "flaky-etl"},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: "flaky-etl", UID: "job-uid-2", Controller: ptr(true)}},
			},
			Spec: corev1.PodSpec{RestartPolicy: corev1.RestartPolicyOnFailure, Containers: []corev1.Container{{Name: "etl", Image: "etl:1.0"}}},
			Status: corev1.PodStatus{
				Phase: corev1.PodSucceeded,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: "etl", Ready: false, RestartCount: 1,
					State:                corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "Completed", ExitCode: 0}},
					LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 1}},
				}},
			},
		}
		if isPodHealthy(restartedSucceededPod) {
			t.Fatal("isPodHealthy must return false for PodSucceeded with RestartCount > 0")
		}
		api := fake.NewClientset(job, restartedSucceededPod)
		inv := NewWithClient(api, "prod", "batch").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "jobs", Namespace: "batch", Name: "flaky-etl", UID: "job-uid-2"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		if bundle.IsHealthyCapture(b.Investigation) {
			t.Fatalf("Job with restarted OnFailure PodSucceeded child must not be marked healthy:\n%s", b.SummaryMarkdown)
		}
		if !strings.Contains(b.SummaryMarkdown, "restarts 1") {
			t.Fatalf("expected child Pod restart surfaced in summary:\n%s", b.SummaryMarkdown)
		}

		t.Run("no child detail fits", func(t *testing.T) {
			large := restartedSucceededPod.DeepCopy()
			for i := range 8 {
				large.Status.Conditions = append(large.Status.Conditions, corev1.PodCondition{
					Type: corev1.PodConditionType(fmt.Sprintf("condition-%d", i)), Message: strings.Repeat("&", 1700),
				})
			}
			inv := NewWithClient(fake.NewClientset(job, large), "prod", "batch").CollectInvestigation(context.Background(), resourceRef("jobs", job.ObjectMeta), "", nil)
			b := bundle.Build(inv, "test", false)
			pods := findObservation(t, b.Investigation, "Job Pods")
			if retained, _ := core.JSONPointerValue(pods.Payload, "/retained_count"); retained != float64(0) || inv.Outcome.Status != core.StatusPartial {
				t.Fatalf("expected aggregate-only Pod sample, got %v retained, %+v", retained, inv.Outcome)
			}
			for _, cit := range b.Investigation.Citations {
				if cit.ObservationID == pods.ID && cit.JSONPointer == "/unhealthy_count" && strings.Contains(b.SummaryMarkdown, "1 unhealthy/restarting sampled child Pod(s) ["+cit.ID+"]") {
					return
				}
			}
			t.Fatalf("missing cited child count without a retained Pod:\n%s", b.SummaryMarkdown)
		})
	})

	t.Run("Deployment sampled child Pod with containers Ready=true and PodReady=False readiness gate is surfaced as unhealthy", func(t *testing.T) {
		replicas := int32(1)
		sel := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "apps", UID: "dep-g1", Generation: 1, ResourceVersion: "1"},
			Spec:       appsv1.DeploymentSpec{Replicas: &replicas, Selector: sel},
			Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1},
		}
		rs := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Name: "web-rs1", Namespace: "apps", UID: "rs-g1", Labels: map[string]string{"app": "web"},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: "dep-g1", Controller: ptr(true)}},
			},
			Spec: appsv1.ReplicaSetSpec{Replicas: &replicas, Selector: sel},
		}
		gatedPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "web-rs1-pod1", Namespace: "apps", UID: "pod-g1", Labels: map[string]string{"app": "web"},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-rs1", UID: "rs-g1", Controller: ptr(true)}},
			},
			Spec: corev1.PodSpec{
				ReadinessGates: []corev1.PodReadinessGate{{ConditionType: "example.com/lb"}},
				Containers:     []corev1.Container{{Name: "web", Image: "nginx"}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{
					{Type: corev1.PodReady, Status: corev1.ConditionFalse, Reason: "ReadinessGatesNotReady"},
					{Type: "example.com/lb", Status: corev1.ConditionFalse},
				},
				ContainerStatuses: []corev1.ContainerStatus{{Name: "web", Ready: true, RestartCount: 0}},
			},
		}
		api := fake.NewClientset(dep, rs, gatedPod)
		inv := NewWithClient(api, "prod", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "deployments", Namespace: "apps", Name: "web", UID: "dep-g1"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		if bundle.IsHealthyCapture(b.Investigation) {
			t.Fatalf("Deployment with readiness-gate-unready child Pod must not be marked healthy:\n%s", b.SummaryMarkdown)
		}
		if !strings.Contains(b.SummaryMarkdown, "web-rs1-pod1") {
			t.Fatalf("readiness-gate-unready sampled child Pod dropped from summary:\n%s", b.SummaryMarkdown)
		}
	})
}

func TestReviewExternalNameAndSelectorlessServiceOutcomes(t *testing.T) {
	t.Run("valid ExternalName Service is healthy with StatusCompleted and zero gaps", func(t *testing.T) {
		extSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "rds-primary", Namespace: "apps", UID: "svc-ext-1", ResourceVersion: "1"},
			Spec: corev1.ServiceSpec{
				Type:         corev1.ServiceTypeExternalName,
				ExternalName: "db.internal.example.com",
			},
		}
		inv := NewWithClient(fake.NewClientset(extSvc), "prod", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "rds-primary", UID: "svc-ext-1"}, "", nil)
		if inv.Outcome == nil || inv.Outcome.Status != core.StatusCompleted || !inv.Outcome.Usable || len(inv.Outcome.Gaps) != 0 {
			t.Fatalf("valid ExternalName Service expected StatusCompleted with 0 gaps, got %+v", inv.Outcome)
		}
		b := bundle.Build(inv, "0.3.0-test", false)
		if !bundle.IsHealthyCapture(b.Investigation) {
			t.Fatalf("valid ExternalName Service must be healthy:\n%s", b.SummaryMarkdown)
		}
		svcObs := findObservation(t, b.Investigation, "Service snapshot")
		if !strings.Contains(svcObs.Payload, "externalName db.internal.example.com") {
			t.Fatalf("Service snapshot summary missing externalName: %s", svcObs.Payload)
		}
		analysis := findObservation(t, b.Investigation, "Service routing analysis")
		var payload map[string]any
		_ = json.Unmarshal([]byte(analysis.Payload), &payload)
		if payload["endpointslices_coverage"] != "inapplicable" || payload["pods_coverage"] != "inapplicable" || payload["healthy"] != true {
			t.Fatalf("unexpected ExternalName routing analysis: %+v", payload)
		}
		md := bundle.RenderMarkdown(b, false)
		if strings.Contains(md, "0 endpoints") || strings.Contains(md, "0/0 effectively ready") {
			t.Fatalf("ExternalName Service falsely claimed 0 endpoints:\n%s", md)
		}
		assertAllRenderedCitationsResolve(t, b.Investigation, md)
	})

	t.Run("ExternalName Service with empty externalName is unhealthy", func(t *testing.T) {
		badExt := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "broken-ext", Namespace: "apps", UID: "svc-ext-2", ResourceVersion: "1"},
			Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: ""},
		}
		inv := NewWithClient(fake.NewClientset(badExt), "prod", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "broken-ext", UID: "svc-ext-2"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		if bundle.IsHealthyCapture(b.Investigation) {
			t.Fatalf("ExternalName Service with empty externalName must be unhealthy:\n%s", b.SummaryMarkdown)
		}
		if !strings.Contains(b.SummaryMarkdown, "empty spec.externalName") {
			t.Fatalf("expected empty spec.externalName finding:\n%s", b.SummaryMarkdown)
		}
	})

	t.Run("healthy selectorless ClusterIP Service with manual EndpointSlice yields StatusCompleted and zero gaps", func(t *testing.T) {
		readyTrue := true
		port443 := int32(443)
		proto := corev1.ProtocolTCP
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: "default", UID: "svc-k8s-1", ResourceVersion: "1"},
			Spec: corev1.ServiceSpec{
				Type:      corev1.ServiceTypeClusterIP,
				ClusterIP: "10.96.0.1",
				Ports:     []corev1.ServicePort{{Name: "https", Port: 443, Protocol: corev1.ProtocolTCP}},
			},
		}
		es := &discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Name: "kubernetes-manual", Namespace: "default", UID: "es-k8s-1", Labels: map[string]string{discoveryv1.LabelServiceName: "kubernetes"}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Port: &port443, Protocol: &proto}},
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"192.168.1.10"}, Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue}}},
		}
		inv := NewWithClient(fake.NewClientset(svc, es), "prod", "default").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "default", Name: "kubernetes", UID: "svc-k8s-1"}, "", nil)
		if inv.Outcome == nil || inv.Outcome.Status != core.StatusCompleted || len(inv.Outcome.Gaps) != 0 {
			t.Fatalf("healthy selectorless Service got contradictory partial/gap outcome: %+v", inv.Outcome)
		}
		b := bundle.Build(inv, "0.3.0-test", false)
		if !bundle.IsHealthyCapture(b.Investigation) {
			t.Fatalf("healthy selectorless Service must be healthy:\n%s", b.SummaryMarkdown)
		}
		analysis := findObservation(t, b.Investigation, "Service routing analysis")
		var payload map[string]any
		_ = json.Unmarshal([]byte(analysis.Payload), &payload)
		if srcObs, ok := payload["source_observations"].(map[string]any); !ok {
			t.Fatalf("missing source_observations")
		} else if _, hasPods := srcObs["pods"]; hasPods {
			t.Fatalf("selectorless Service should omit inapplicable pods from source_observations: %+v", srcObs)
		}
	})
}

func TestReviewR10ExactOnceRedactionAndSanitizationAccounting(t *testing.T) {
	t.Run("long Event message keeps up to 2000 chars and counts secrets, controls, and truncations once", func(t *testing.T) {
		ev1200 := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Name: "ev-1", Namespace: "apps", UID: "ev-u1"},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "p1", Namespace: "apps", UID: "pod-u1"},
			Type:           "Warning",
			Reason:         "Failed\x1b[31m",
			Message:        "token=mysecretval " + strings.Repeat("x", 1200),
		}
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: "apps", UID: "pod-u1", ResourceVersion: "1"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "nginx"}}},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: true}},
			},
		}
		inv := NewWithClient(fake.NewClientset(pod, ev1200), "ctx", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "p1", UID: "pod-u1"}, "", nil)
		if inv.Redactions.SecretsRedacted != 1 || inv.Redactions.ControlsStripped != 1 || inv.Redactions.Truncations != 0 {
			t.Fatalf("1200-char Event miscounted redactions/sanitizations (expected 1 secret, 1 control, 0 truncations): %+v", inv.Redactions)
		}
		evObs := findObservation(t, inv, "Pod events")
		if !strings.Contains(evObs.Payload, strings.Repeat("x", 1100)) {
			t.Fatalf("Event details.message was prematurely capped at 1000 instead of 2000")
		}

		// >2500-char Event counts exactly 1 truncation (not 2).
		ev2500 := ev1200.DeepCopy()
		ev2500.Reason = "Failed"
		ev2500.Message = strings.Repeat("y", 2500)
		inv2 := NewWithClient(fake.NewClientset(pod, ev2500), "ctx", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "p1", UID: "pod-u1"}, "", nil)
		if inv2.Redactions.Truncations != 1 || inv2.Redactions.SecretsRedacted != 0 {
			t.Fatalf("2500-char Event double-counted truncations: %+v", inv2.Redactions)
		}
	})

	t.Run("echoed projection fields on PVC and Pod count once rather than 2x or 3x", func(t *testing.T) {
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: "apps", UID: "pvc-1"},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.PersistentVolumeClaimPhase("Pending\x1b[31m")},
		}
		_, pvcStats := pvcResourceWithStats(pvc)
		if pvcStats.ControlsStripped != 1 {
			t.Fatalf("PVC phase control was counted %d times, want 1", pvcStats.ControlsStripped)
		}

		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "p2", Namespace: "apps", UID: "pod-2"},
			Spec:       corev1.PodSpec{NodeName: "node-\x1b[31m1", Containers: []corev1.Container{{Name: "a", Image: "img"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodFailed, Reason: "Evicted\x1b[32m"},
		}
		_, podStats := podResourceWithStats(pod)
		if podStats.ControlsStripped != 2 {
			t.Fatalf("Pod reason + nodeName controls counted %d times, want 2", podStats.ControlsStripped)
		}
	})

	t.Run("long observation error and unsupported owner.Kind count accurately without double-counting", func(t *testing.T) {
		c, cancel := newCaptureSession(NewWithClient(fake.NewClientset(), "ctx", "apps"), context.Background(), "pod", "apps", core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "p", UID: "u"}, 5, nil)
		defer cancel()
		c.gap("Long error title", "kubernetes/pods", c.caseData.Target, "", strings.Repeat("e", 1500))
		if c.caseData.Redactions.Truncations != 1 {
			t.Fatalf("1500-char observation error double-counted truncations into Limitations: %+v", c.caseData.Redactions)
		}

		c2, cancel2 := newCaptureSession(NewWithClient(fake.NewClientset(), "ctx", "apps"), context.Background(), "pod", "apps", core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "p", UID: "u"}, 5, nil)
		defer cancel2()
		c2.owners(metav1.ObjectMeta{
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "Custom\x1b[31mCtrl", Name: "my-ctrl", UID: "uid-c1", Controller: ptr(true),
			}},
		}, c2.caseData.Target, true)
		if c2.caseData.Redactions.ControlsStripped != 1 {
			t.Fatalf("unsupported owner.Kind control char was not counted once: %+v", c2.caseData.Redactions)
		}
	})

	t.Run("server overflow >16 KiB multi-byte log stream preserves valid UTF-8 and increments Truncations", func(t *testing.T) {
		// 6000 3-byte runes = 18,000 bytes > 16,000 logBytes, ending mid-rune if sliced raw!
		bigUTF8Log := strings.Repeat("界", 6000) + "\n"
		pod := &corev1.Pod{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
			ObjectMeta: metav1.ObjectMeta{Name: "utf8-pod", Namespace: "apps", UID: types.UID("u-utf8"), ResourceVersion: "1"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "img"}}},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: "app", Ready: false, RestartCount: 2, ContainerID: "containerd://c1",
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
				}},
			},
		}
		var mu sync.Mutex
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch r.URL.Path {
			case "/api/v1/namespaces/apps/pods/utf8-pod":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(pod)
			case "/api/v1/namespaces/apps/pods/utf8-pod/log":
				if r.URL.Query().Get("previous") == "true" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte(bigUTF8Log))
			case "/api/v1/namespaces/apps/events":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(&corev1.EventList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "EventList"}})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		client, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		inv := NewWithClient(client, "ctx", "apps").CollectCrashLoop(context.Background(), core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "utf8-pod", UID: "u-utf8"}, "app", nil)
		curLog := findObservation(t, inv, "Current logs · app")
		if !utf8.ValidString(curLog.Payload) || strings.ContainsRune(curLog.Payload, '\ufffd') {
			t.Fatalf("overflow log truncation split multi-byte UTF-8 rune: valid=%v", utf8.ValidString(curLog.Payload))
		}
		if inv.Redactions.Truncations != 1 {
			t.Fatalf("overflow log stream expected Truncations=1, got %+v", inv.Redactions)
		}
	})
}

func TestReviewR08DaemonSetAndReplicaSetRolloutBoundaries(t *testing.T) {
	t.Run("DaemonSet gates ScaledToZero and Ready on ObservedGeneration >= Generation and NumberMisscheduled == 0", func(t *testing.T) {
		unreconciled := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "ops", UID: "ds-1", Generation: 1},
			Status:     appsv1.DaemonSetStatus{ObservedGeneration: 0, DesiredNumberScheduled: 0},
		}
		if res := daemonSetResource(unreconciled); res.Status != "Progressing" {
			t.Fatalf("unreconciled DaemonSet (Gen=1, ObsGen=0, Desired=0) expected Progressing, got %q", res.Status)
		}

		reconciledZero := unreconciled.DeepCopy()
		reconciledZero.Status.ObservedGeneration = 1
		if res := daemonSetResource(reconciledZero); res.Status != "ScaledToZero" {
			t.Fatalf("reconciled DaemonSet (Desired=0, Misscheduled=0) expected ScaledToZero, got %q", res.Status)
		}

		misscheduled := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "ops", UID: "ds-2", Generation: 1},
			Status: appsv1.DaemonSetStatus{
				ObservedGeneration:     1,
				DesiredNumberScheduled: 2,
				CurrentNumberScheduled: 2,
				UpdatedNumberScheduled: 2,
				NumberReady:            2,
				NumberAvailable:        2,
				NumberMisscheduled:     1,
			},
		}
		if res := daemonSetResource(misscheduled); res.Status == "Ready" {
			t.Fatalf("misscheduled DaemonSet must not report Ready: got %q", res.Status)
		}

		cleanReady := misscheduled.DeepCopy()
		cleanReady.Status.NumberMisscheduled = 0
		if res := daemonSetResource(cleanReady); res.Status != "Ready" {
			t.Fatalf("clean reconciled DaemonSet expected Ready, got %q", res.Status)
		}
	})

	t.Run("ReplicaSet requires AvailableReplicas >= desired and Replicas <= desired before Ready", func(t *testing.T) {
		desired := int32(2)
		notAvailable := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Name: "web-rs", Namespace: "apps", UID: "rs-1", Generation: 2},
			Spec:       appsv1.ReplicaSetSpec{Replicas: &desired},
			Status:     appsv1.ReplicaSetStatus{ObservedGeneration: 2, Replicas: 2, ReadyReplicas: 2, AvailableReplicas: 1},
		}
		if res := replicaSetResource(notAvailable); res.Status != "Progressing" {
			t.Fatalf("ReplicaSet during MinReadySeconds (Available=1 < 2) expected Progressing, got %q", res.Status)
		}

		scalingDown := notAvailable.DeepCopy()
		scalingDown.Status.AvailableReplicas = 2
		scalingDown.Status.Replicas = 3
		if res := replicaSetResource(scalingDown); res.Status != "Progressing" {
			t.Fatalf("ReplicaSet scaling down (Replicas=3 > desired=2) expected Progressing, got %q", res.Status)
		}

		ready := notAvailable.DeepCopy()
		ready.Status.AvailableReplicas = 2
		ready.Status.Replicas = 2
		if res := replicaSetResource(ready); res.Status != "Ready" {
			t.Fatalf("clean ReplicaSet expected Ready, got %q", res.Status)
		}

		zero := int32(0)
		scalingToZero := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Name: "web-old", Namespace: "apps", UID: "rs-2", Generation: 3},
			Spec:       appsv1.ReplicaSetSpec{Replicas: &zero},
			Status:     appsv1.ReplicaSetStatus{ObservedGeneration: 3, Replicas: 1},
		}
		if res := replicaSetResource(scalingToZero); res.Status != "Progressing" {
			t.Fatalf("ReplicaSet still terminating pods toward 0 expected Progressing, got %q", res.Status)
		}
		scalingToZero.Status.Replicas = 0
		if res := replicaSetResource(scalingToZero); res.Status != "ScaledToZero" {
			t.Fatalf("reconciled 0-replica ReplicaSet expected ScaledToZero, got %q", res.Status)
		}
	})
}
