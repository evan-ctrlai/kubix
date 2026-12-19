package kube

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/core"
)

func TestR01MissingContainerStatusAndControllerTemplates(t *testing.T) {
	t.Run("pending pod without container status omits runtime fields and unknown totals", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "pending-app", Namespace: "apps", UID: "pod-pend-1", ResourceVersion: "1"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name:  "app",
					Image: "registry.example/app:1.0",
					Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}
		res := podResource(pod)
		if strings.Contains(res.Summary, "Ready 0/1") || strings.Contains(res.Summary, "restarts 0") {
			t.Fatalf("pending pod without status fabricated zero totals in summary: %q", res.Summary)
		}
		containers := res.Details["containers"].([]any)
		c0 := containers[0].(map[string]any)
		if c0["image"] != "registry.example/app:1.0" {
			t.Fatalf("template config lost: %+v", c0)
		}
		for _, field := range []string{"ready", "restart_count", "state", "last_state"} {
			if _, exists := c0[field]; exists {
				t.Fatalf("missing status entry fabricated runtime field %q: %+v", field, c0)
			}
		}

		api := fake.NewClientset(pod)
		inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "pending-app", UID: "pod-pend-1"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		for _, cit := range b.Investigation.Citations {
			if strings.HasPrefix(cit.JSONPointer, "/details/containers/") &&
				(strings.HasSuffix(cit.JSONPointer, "/ready") || strings.HasSuffix(cit.JSONPointer, "/restart_count")) {
				t.Fatalf("pending pod without status created unsupported runtime citation: %+v", cit)
			}
		}
		if strings.Contains(b.SummaryMarkdown, "has 0 restarts") {
			t.Fatalf("pending pod summary fabricated 0 restarts:\n%s", b.SummaryMarkdown)
		}
	})

	t.Run("one missing of two containers labels partial totals and preserves present status", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "partial-pod", Namespace: "apps", UID: "pod-part-1"},
			Spec: corev1.PodSpec{
				NodeName: "worker-1",
				Containers: []corev1.Container{
					{Name: "app", Image: "app:1"},
					{Name: "sidecar", Image: "sidecar:1"},
				},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{Name: "app", Ready: true, RestartCount: 0},
				},
			},
		}
		res := podResource(pod)
		if strings.Contains(res.Summary, "Ready 1/2 |") || strings.Contains(res.Summary, "| restarts 0 |") {
			t.Fatalf("partial container statuses produced unlabeled total in summary: %q", res.Summary)
		}
		containers := res.Details["containers"].([]any)
		c0 := containers[0].(map[string]any)
		c1 := containers[1].(map[string]any)
		if c0["ready"] != true || c0["restart_count"] != float64(0) {
			t.Fatalf("matched container lost genuine status: %+v", c0)
		}
		for _, field := range []string{"ready", "restart_count", "state", "last_state"} {
			if _, exists := c1[field]; exists {
				t.Fatalf("unmatched second container fabricated runtime field %q: %+v", field, c1)
			}
		}
	})

	t.Run("missing init container status omits init runtime fields and labels partial restart total", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "init-missing", Namespace: "apps", UID: "pod-init-1"},
			Spec: corev1.PodSpec{
				NodeName:       "worker-1",
				InitContainers: []corev1.Container{{Name: "migrate", Image: "migrate:1"}},
				Containers:     []corev1.Container{{Name: "app", Image: "app:1"}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				// Deliberately put a bogus status for "migrate" in ContainerStatuses (wrong type) to verify name+type matching.
				ContainerStatuses: []corev1.ContainerStatus{
					{Name: "app", Ready: true, RestartCount: 0},
					{Name: "migrate", Ready: true, RestartCount: 9},
				},
			},
		}
		res := podResource(pod)
		if strings.Contains(res.Summary, "| restarts 0 |") || strings.Contains(res.Summary, "restarts 9") {
			t.Fatalf("missing init status must label partial restarts and ignore wrong-type status: %q", res.Summary)
		}
		containers := res.Details["containers"].([]any)
		var initEntry map[string]any
		for _, raw := range containers {
			m := raw.(map[string]any)
			if m["kind"] == "init" {
				initEntry = m
			}
		}
		if initEntry == nil {
			t.Fatal("missing init container entry")
		}
		for _, field := range []string{"ready", "restart_count", "state", "last_state"} {
			if _, exists := initEntry[field]; exists {
				t.Fatalf("init container without init status fabricated runtime field %q: %+v", field, initEntry)
			}
		}
	})

	t.Run("genuine reported zero and false are preserved", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "starting-pod", Namespace: "apps", UID: "pod-zero-1"},
			Spec: corev1.PodSpec{
				NodeName:   "worker-1",
				Containers: []corev1.Container{{Name: "app", Image: "app:1"}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: "app", Ready: false, RestartCount: 0,
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
				}},
			},
		}
		res := podResource(pod)
		if !strings.Contains(res.Summary, "Ready 0/1 | restarts 0 |") {
			t.Fatalf("genuine zero/false summary corrupted: %q", res.Summary)
		}
		c0 := res.Details["containers"].([]any)[0].(map[string]any)
		if ready, ok := c0["ready"].(bool); !ok || ready {
			t.Fatalf("genuine ready=false lost: %+v", c0)
		}
		if rc, ok := c0["restart_count"].(float64); !ok || rc != 0 {
			t.Fatalf("genuine restart_count=0 lost: %+v", c0)
		}
	})

	t.Run("every projected controller template omits runtime fields and citations", func(t *testing.T) {
		tpl := corev1.PodTemplateSpec{
			Spec: corev1.PodSpec{
				InitContainers: []corev1.Container{{Name: "init-cfg", Image: "busybox:1"}},
				Containers:     []corev1.Container{{Name: "web", Image: "nginx:1.27"}},
			},
		}
		resources := []core.Resource{
			deploymentResource(&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "d", Namespace: "apps", UID: "u1"}, Spec: appsv1.DeploymentSpec{Template: tpl}}),
			replicaSetResource(&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "rs", Namespace: "apps", UID: "u2"}, Spec: appsv1.ReplicaSetSpec{Template: tpl}}),
			statefulSetResource(&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "sts", Namespace: "apps", UID: "u3"}, Spec: appsv1.StatefulSetSpec{Template: tpl}}),
			daemonSetResource(&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "ds", Namespace: "apps", UID: "u4"}, Spec: appsv1.DaemonSetSpec{Template: tpl}}),
			jobResource(&batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "j", Namespace: "apps", UID: "u5"}, Spec: batchv1.JobSpec{Template: tpl}}),
		}
		for _, res := range resources {
			containers := res.Details["containers"].([]any)
			if len(containers) != 2 {
				t.Fatalf("%s expected 2 template containers, got %d", res.Ref.Kind, len(containers))
			}
			for _, raw := range containers {
				c := raw.(map[string]any)
				if c["image"] == "" {
					t.Fatalf("%s template container lost image: %+v", res.Ref.Kind, c)
				}
				for _, field := range []string{"ready", "restart_count", "state", "last_state"} {
					if _, exists := c[field]; exists {
						t.Fatalf("%s template container fabricated runtime field %q: %+v", res.Ref.Kind, field, c)
					}
				}
			}
		}
	})
}

func TestR08ControllerAvailabilityAndCompletionSemantics(t *testing.T) {
	t.Run("job with failed attempt, no active pod, remaining retries, and no terminal condition stays nonterminal", func(t *testing.T) {
		backoff := int32(6)
		retrying := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Name: "retry-job", Namespace: "apps", UID: "job-retry"},
			Spec:       batchv1.JobSpec{Completions: ptr(int32(1)), BackoffLimit: &backoff},
			Status:     batchv1.JobStatus{Active: 0, Succeeded: 0, Failed: 1},
		}
		got := jobResource(retrying)
		if got.Status == "Failed" || got.Status == "Complete" {
			t.Fatalf("retrying job without terminal condition marked terminal %q", got.Status)
		}

		failed := retrying.DeepCopy()
		failed.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, Reason: "BackoffLimitExceeded"}}
		if s := jobResource(failed).Status; s != "Failed" {
			t.Fatalf("job with JobFailed=True got %q, want Failed", s)
		}

		complete := retrying.DeepCopy()
		complete.Status.Succeeded = 1
		complete.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}}
		if s := jobResource(complete).Status; s != "Complete" {
			t.Fatalf("job with JobComplete=True got %q, want Complete", s)
		}
	})

	t.Run("statefulset during minReadySeconds stays incomplete until availability catches up", func(t *testing.T) {
		sts := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "apps", UID: "sts-minready", Generation: 2},
			Spec:       appsv1.StatefulSetSpec{Replicas: ptr(int32(3)), MinReadySeconds: 60},
			Status: appsv1.StatefulSetStatus{
				ObservedGeneration: 2,
				Replicas:           3,
				ReadyReplicas:      3,
				CurrentReplicas:    3,
				UpdatedReplicas:    3,
				AvailableReplicas:  0,
			},
		}
		if s := statefulSetResource(sts).Status; s != "Progressing" {
			t.Fatalf("StatefulSet with 0 available during minReadySeconds got %q, want Progressing", s)
		}
		sts.Status.AvailableReplicas = 3
		if s := statefulSetResource(sts).Status; s != "Ready" {
			t.Fatalf("StatefulSet after availability caught up got %q, want Ready", s)
		}
	})

	t.Run("deployment with old replica still running stays progressing until old replica gone", func(t *testing.T) {
		rolling := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "apps", UID: "dep-rolling", Generation: 5},
			Spec:       appsv1.DeploymentSpec{Replicas: ptr(int32(2))},
			Status: appsv1.DeploymentStatus{
				ObservedGeneration:  5,
				Replicas:            3, // 2 updated + 1 old replica still running
				UpdatedReplicas:     2,
				ReadyReplicas:       3,
				AvailableReplicas:   2,
				UnavailableReplicas: 0,
				Conditions: []appsv1.DeploymentCondition{
					{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue},
					{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "ReplicaSetUpdated"},
				},
			},
		}
		if s := deploymentResource(rolling).Status; s != "Progressing" {
			t.Fatalf("Deployment with 1 old replica still running got %q, want Progressing", s)
		}
		// Namespace classification must match direct capture.
		b := NewWithClient(fake.NewClientset(rolling), "test", "apps")
		nsInv := b.CollectInvestigation(context.Background(), core.ResourceRef{Kind: "namespace", Namespace: "apps", Name: "apps"}, "", nil)
		depsObs := findObservation(t, nsInv, "Namespace Deployments")
		if !strings.Contains(depsObs.Payload, `"degraded_count":1`) || !strings.Contains(depsObs.Payload, `"available_count":0`) {
			t.Fatalf("namespace classification disagreed with direct capture: %s", depsObs.Payload)
		}

		// Stale generation stays Progressing even if counts match.
		stale := rolling.DeepCopy()
		stale.Status.Replicas = 2
		stale.Status.ReadyReplicas = 2
		stale.Status.ObservedGeneration = 4
		if s := deploymentResource(stale).Status; s != "Progressing" {
			t.Fatalf("stale generation deployment got %q, want Progressing", s)
		}

		// Blocked progress becomes Degraded / Progressing.
		blocked := rolling.DeepCopy()
		blocked.Status.Replicas = 2
		blocked.Status.ReadyReplicas = 2
		blocked.Status.Conditions = []appsv1.DeploymentCondition{
			{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse, Reason: "ProgressDeadlineExceeded"},
		}
		if s := deploymentResource(blocked).Status; s != "Degraded" {
			t.Fatalf("Progressing=False deployment got %q, want Degraded", s)
		}

		// Positive control: old replica gone and completion conditions hold.
		done := rolling.DeepCopy()
		done.Status.Replicas = 2
		done.Status.ReadyReplicas = 2
		if s := deploymentResource(done).Status; s != "Available" {
			t.Fatalf("completed deployment got %q, want Available", s)
		}

		// Scale-to-zero behavior preserved.
		scaledZero := rolling.DeepCopy()
		scaledZero.Spec.Replicas = ptr(int32(0))
		if s := deploymentResource(scaledZero).Status; s != "ScaledToZero" {
			t.Fatalf("scaled-to-zero deployment got %q, want ScaledToZero", s)
		}
	})

	t.Run("daemonset availability and generation checks preserved", func(t *testing.T) {
		ds := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "apps", UID: "ds-1", Generation: 2},
			Spec:       appsv1.DaemonSetSpec{MinReadySeconds: 30},
			Status: appsv1.DaemonSetStatus{
				ObservedGeneration:     2,
				DesiredNumberScheduled: 3,
				CurrentNumberScheduled: 3,
				UpdatedNumberScheduled: 3,
				NumberReady:            3,
				NumberAvailable:        0,
				NumberUnavailable:      0,
			},
		}
		if s := daemonSetResource(ds).Status; s != "Progressing" {
			t.Fatalf("DaemonSet with 0 available got %q, want Progressing", s)
		}
		ds.Status.NumberAvailable = 3
		if s := daemonSetResource(ds).Status; s != "Ready" {
			t.Fatalf("DaemonSet after availability caught up got %q, want Ready", s)
		}
		ds.Status.ObservedGeneration = 1
		if s := daemonSetResource(ds).Status; s != "Progressing" {
			t.Fatalf("stale generation DaemonSet got %q, want Progressing", s)
		}
		ds.Status.ObservedGeneration = 2
		ds.Status.NumberUnavailable = 1
		if s := daemonSetResource(ds).Status; s != "Degraded" {
			t.Fatalf("DaemonSet with unavailable got %q, want Degraded", s)
		}
	})
}

func TestR03CollectorHealthAndReplacementSemantics(t *testing.T) {
	t.Run("isPodHealthy requires PodReady=True and satisfied readiness gates", func(t *testing.T) {
		base := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "apps", UID: "pod-1"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx"}}},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{Name: "web", Ready: true, RestartCount: 0}},
			},
		}
		// Missing PodReady condition must not be healthy.
		if isPodHealthy(base) {
			t.Fatal("Running pod with missing PodReady condition classified healthy")
		}
		// PodReady=False must not be healthy.
		falsePod := base.DeepCopy()
		falsePod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse, Reason: "ReadinessGatesNotReady"}}
		if isPodHealthy(falsePod) {
			t.Fatal("Running pod with PodReady=False classified healthy")
		}
		// PodReady=Unknown must not be healthy.
		unknownPod := base.DeepCopy()
		unknownPod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionUnknown}}
		if isPodHealthy(unknownPod) {
			t.Fatal("Running pod with PodReady=Unknown classified healthy")
		}
		// Satisfied readiness gate control must be healthy.
		gatePod := base.DeepCopy()
		gatePod.Spec.ReadinessGates = []corev1.PodReadinessGate{{ConditionType: "example.com/lb-ready"}}
		gatePod.Status.Conditions = []corev1.PodCondition{
			{Type: corev1.PodReady, Status: corev1.ConditionTrue},
			{Type: "example.com/lb-ready", Status: corev1.ConditionTrue},
		}
		if !isPodHealthy(gatePod) {
			t.Fatal("Running pod with PodReady=True and satisfied readiness gate classified unhealthy")
		}
	})

	t.Run("available deployment with ready restarting child pod retains both facts without denying restarts", func(t *testing.T) {
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "apps", UID: "dep-api", Generation: 2, ResourceVersion: "10"},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr(int32(1)),
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
				Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "api:2"}}}},
			},
			Status: appsv1.DeploymentStatus{
				ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1, UnavailableReplicas: 0,
				Conditions: []appsv1.DeploymentCondition{
					{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue},
					{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue},
				},
			},
		}
		rs := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Name: "api-v2", Namespace: "apps", UID: "rs-api", Labels: map[string]string{"app": "api"},
				Annotations:     map[string]string{"deployment.kubernetes.io/revision": "2"},
				OwnerReferences: []metav1.OwnerReference{ownerRef("apps/v1", "Deployment", "api", "dep-api")},
			},
			Spec:   appsv1.ReplicaSetSpec{Replicas: ptr(int32(1)), Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}},
			Status: appsv1.ReplicaSetStatus{Replicas: 1, ReadyReplicas: 1, AvailableReplicas: 1},
		}
		child := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "api-v2-abc", Namespace: "apps", UID: "pod-child-1", Labels: map[string]string{"app": "api"},
				OwnerReferences: []metav1.OwnerReference{ownerRef("apps/v1", "ReplicaSet", "api-v2", "rs-api")},
			},
			Spec: corev1.PodSpec{NodeName: "worker-1", Containers: []corev1.Container{{Name: "api", Image: "api:2"}}},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{Name: "api", Ready: true, RestartCount: 3}},
			},
		}
		api := fake.NewClientset(dep, rs, child)
		inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "deployments", Namespace: "apps", Name: "api", UID: "dep-api"}, "", nil)
		b := bundle.Build(inv, "0.3.0-test", false)
		if bundle.IsHealthyCapture(b.Investigation) {
			t.Fatalf("Available deployment with 3-restart child pod must not be marked healthy")
		}
		md := bundle.RenderMarkdown(b, false)
		if strings.Contains(md, "No active failure, restarts, or warning events") {
			t.Fatalf("summary falsely denied restarts:\n%s", md)
		}
		if !strings.Contains(md, "**Available**") || !strings.Contains(md, "restarts 3") {
			t.Fatalf("summary must retain both Available status and child 3 restarts:\n%s", md)
		}
	})

	t.Run("same-name replacement on final GET preserves original citations and distinguishes from RV change and unavailable read", func(t *testing.T) {
		initial := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "apps", UID: "uid-orig", Generation: 1, ResourceVersion: "10"},
			Spec:       appsv1.DeploymentSpec{Replicas: ptr(int32(1)), Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}},
			Status: appsv1.DeploymentStatus{
				ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1,
				Conditions: []appsv1.DeploymentCondition{{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue}},
			},
		}

		// 1) Replacement on final GET
		{
			var gets atomic.Int32
			api := fake.NewClientset(initial)
			api.PrependReactor("get", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
				if gets.Add(1) == 1 {
					return true, initial.DeepCopy(), nil
				}
				rep := initial.DeepCopy()
				rep.UID = "uid-replacement"
				rep.ResourceVersion = "99"
				return true, rep, nil
			})
			inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "deployments", Namespace: "apps", Name: "web", UID: "uid-orig"}, "", nil)
			b := bundle.Build(inv, "0.3.0-test", false)
			if bundle.IsHealthyCapture(b.Investigation) {
				t.Fatal("replaced target must not be marked healthy")
			}
			// Original citations under uid-orig must survive and resolve.
			var origCitationResolved bool
			for _, cit := range b.Investigation.Citations {
				obs, _, ok := b.Investigation.ResolveCitation(cit.ID)
				if ok && obs.Ref.UID == "uid-orig" && cit.JSONPointer == "/status" {
					origCitationResolved = true
				}
			}
			if !origCitationResolved {
				t.Fatal("original citation under uid-orig was lost")
			}
			md := bundle.RenderMarkdown(b, false)
			if !strings.Contains(strings.ToLower(md), "replaced") || !strings.Contains(md, "uid-orig") || !strings.Contains(md, "uid-replacement") {
				t.Fatalf("replacement limitation not visible in markdown:\n%s", md)
			}
		}

		// 2) Ordinary RV change (same UID)
		{
			var gets atomic.Int32
			api := fake.NewClientset(initial)
			api.PrependReactor("get", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
				if gets.Add(1) == 1 {
					return true, initial.DeepCopy(), nil
				}
				updated := initial.DeepCopy()
				updated.ResourceVersion = "11"
				return true, updated, nil
			})
			inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "deployments", Namespace: "apps", Name: "web", UID: "uid-orig"}, "", nil)
			b := bundle.Build(inv, "0.3.0-test", false)
			md := bundle.RenderMarkdown(b, false)
			if strings.Contains(strings.ToLower(md), "was replaced") {
				t.Fatalf("ordinary RV change falsely reported as replacement:\n%s", md)
			}
			if !strings.Contains(strings.ToLower(md), "resource version") && !strings.Contains(strings.ToLower(md), "state changed") {
				t.Fatalf("ordinary RV change not noted:\n%s", md)
			}
		}

		// 3) Unavailable final verification GET
		{
			var gets atomic.Int32
			api := fake.NewClientset(initial)
			api.PrependReactor("get", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
				if gets.Add(1) == 1 {
					return true, initial.DeepCopy(), nil
				}
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "deployments"}, "web", errors.New("denied"))
			})
			inv := NewWithClient(api, "test", "apps").CollectInvestigation(context.Background(), core.ResourceRef{Kind: "deployments", Namespace: "apps", Name: "web", UID: "uid-orig"}, "", nil)
			b := bundle.Build(inv, "0.3.0-test", false)
			if bundle.IsHealthyCapture(b.Investigation) {
				t.Fatal("unavailable final identity verification must not earn unconditional healthy status")
			}
			md := bundle.RenderMarkdown(b, false)
			if strings.Contains(strings.ToLower(md), "was replaced") {
				t.Fatalf("unavailable verification falsely reported as replacement:\n%s", md)
			}
			raw, _ := json.Marshal(b)
			if !strings.Contains(string(raw), "Deployment identity verification") {
				t.Fatalf("missing verification gap in JSON")
			}
		}
	})
}
