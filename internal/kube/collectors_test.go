package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/core"
)

func ownerRef(apiVersion, kind, name, uid string) metav1.OwnerReference {
	yes := true
	return metav1.OwnerReference{APIVersion: apiVersion, Kind: kind, Name: name, UID: types.UID(uid), Controller: &yes}
}

func TestCollectPodPendingPVCAndQuotaAndImagePullSkipsLogs(t *testing.T) {
	sc := "fast-ssd"
	pendingPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "db-0", Namespace: "apps", UID: "pod-pending-1", ResourceVersion: "10",
			OwnerReferences: []metav1.OwnerReference{ownerRef("apps/v1", "StatefulSet", "db", "sts-1")}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "db", Image: "postgres:17"}},
			Volumes:    []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-db-0"}}}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{{
				Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: "Unschedulable", Message: "0/2 nodes available: persistentvolumeclaim data-db-0 not bound",
			}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "db", Ready: false, RestartCount: 0,
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "Back-off pulling image"}},
			}},
		},
	}
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "apps", UID: "sts-1", ResourceVersion: "11"},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr(int32(1))},
		Status:     appsv1.StatefulSetStatus{ReadyReplicas: 0},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "data-db-0", Namespace: "apps", UID: "pvc-1", ResourceVersion: "12"},
		Spec: corev1.PersistentVolumeClaimSpec{
			StorageClassName: &sc,
			Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("20Gi")}},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}
	quota := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Name: "ns-quota", Namespace: "apps", UID: "rq-1"},
		Status: corev1.ResourceQuotaStatus{
			Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("10")},
			Used: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("10")},
		},
	}

	api := fake.NewClientset(pendingPod, sts, pvc, quota)
	b := NewWithClient(api, "test", "apps")
	inv := b.CollectInvestigation(context.Background(), core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "db-0", UID: "pod-pending-1"}, "", nil)

	// Should follow StatefulSet owner, capture PVC + ResourceQuota, and skip logs because container never started.
	findObservation(t, inv, "StatefulSet owner")
	pvcObs := findObservation(t, inv, "Referenced PVC · data-db-0")
	if !strings.Contains(pvcObs.Payload, "Pending") || !strings.Contains(pvcObs.Payload, "fast-ssd") {
		t.Fatalf("PVC payload missing Pending/fast-ssd: %s", pvcObs.Payload)
	}
	findObservation(t, inv, "Namespace ResourceQuotas")
	for _, obs := range inv.Observations {
		if obs.Source == "kubernetes/pods/log" {
			t.Fatalf("expected logs skipped for never-started ImagePullBackOff container, got %+v", obs)
		}
	}
	bObj := bundle.Build(inv, "0.3.0-dev", false)
	if !strings.Contains(bObj.SummaryMarkdown, "data-db-0") || !strings.Contains(bObj.SummaryMarkdown, "Unschedulable") {
		t.Fatalf("summary missing PVC/scheduling context:\n%s", bObj.SummaryMarkdown)
	}
}

func TestCollectPodOOMKilledReadsNodeAndDegradesOn403(t *testing.T) {
	oomPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Namespace: "apps", UID: "pod-oom-1", ResourceVersion: "20",
			OwnerReferences: []metav1.OwnerReference{ownerRef("batch/v1", "Job", "nightly-1", "job-1")}},
		Spec: corev1.PodSpec{
			NodeName: "node-a",
			Containers: []corev1.Container{{
				Name: "worker", Image: "busybox",
				Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")}},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodFailed,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "worker", Ready: false, RestartCount: 1, ContainerID: "containerd://abc",
				State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137}},
			}},
		},
	}
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "nightly-1", Namespace: "apps", UID: "job-1",
			OwnerReferences: []metav1.OwnerReference{ownerRef("batch/v1", "CronJob", "nightly", "cj-1")}},
	}
	cj := &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: "apps", UID: "cj-1"},
		Spec:       batchv1.CronJobSpec{Schedule: "0 * * * *"},
	}

	api := fake.NewClientset(oomPod, job, cj)
	api.PrependReactor("get", "nodes", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "node-a", errors.New("forbidden"))
	})
	b := NewWithClient(api, "test", "apps")
	inv := b.CollectInvestigation(context.Background(), core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "worker-1", UID: "pod-oom-1"}, "", nil)

	findObservation(t, inv, "Job owner")
	findObservation(t, inv, "CronJob owner")
	nodeObs := findObservation(t, inv, "Assigned Node · node-a")
	if nodeObs.State != "unavailable" || len(nodeObs.Errors) == 0 || !strings.Contains(nodeObs.Errors[0], "403") {
		t.Fatalf("expected graceful 403 gap on Node read: %+v", nodeObs)
	}
}

func TestCollectDeploymentRollout(t *testing.T) {
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "checkout", Namespace: "apps", UID: "dep-1", Generation: 3, ResourceVersion: "30"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr(int32(2)),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "checkout"}},
		},
		Status: appsv1.DeploymentStatus{
			ReadyReplicas: 0, ObservedGeneration: 3,
			Conditions: []appsv1.DeploymentCondition{{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse, Reason: "ProgressDeadlineExceeded", Message: "ReplicaSet timed out"}},
		},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: "checkout-v3", Namespace: "apps", UID: "rs-3", Labels: map[string]string{"app": "checkout"},
			Annotations:     map[string]string{"deployment.kubernetes.io/revision": "3"},
			OwnerReferences: []metav1.OwnerReference{ownerRef("apps/v1", "Deployment", "checkout", "dep-1")},
		},
		Spec: appsv1.ReplicaSetSpec{Replicas: ptr(int32(2)), Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "checkout"}}},
	}
	rsEvent := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: "rs-ev-1", Namespace: "apps", UID: "ev-rs-1"},
		InvolvedObject: corev1.ObjectReference{Kind: "ReplicaSet", Name: "checkout-v3", Namespace: "apps", UID: "rs-3"},
		Type:           "Warning", Reason: "FailedCreate", Message: "exceeded quota: pods",
	}

	api := fake.NewClientset(dep, rs, rsEvent)
	b := NewWithClient(api, "test", "apps")
	inv := b.CollectInvestigation(context.Background(), core.ResourceRef{Kind: "deployments", Namespace: "apps", Name: "checkout", UID: "dep-1"}, "", nil)

	findObservation(t, inv, "Deployment snapshot")
	findObservation(t, inv, "Owned ReplicaSets")
	rsEvObs := findObservation(t, inv, "Newest ReplicaSet events")
	if !strings.Contains(rsEvObs.Payload, "FailedCreate") {
		t.Fatalf("missing FailedCreate RS event: %s", rsEvObs.Payload)
	}
	bObj := bundle.Build(inv, "0.3.0-dev", false)
	if !strings.Contains(bObj.SummaryMarkdown, "ProgressDeadlineExceeded") || !strings.Contains(bObj.SummaryMarkdown, "FailedCreate") {
		t.Fatalf("deployment summary missing key rollout findings:\n%s", bObj.SummaryMarkdown)
	}
}

func TestCollectServiceTargetPortMismatch(t *testing.T) {
	readyTrue := true
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "orders", Namespace: "apps", UID: "svc-1", ResourceVersion: "1"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.96.0.10",
			Selector:  map[string]string{"app": "orders"},
			Ports:     []corev1.ServicePort{{Port: 80, TargetPort: intstr.FromInt32(9090)}},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "orders-0", Namespace: "apps", UID: "pod-ord-1", Labels: map[string]string{"app": "orders"}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "web", Image: "nginx", Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}}}},
		},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	es := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Name: "orders-abc", Namespace: "apps", UID: "es-1", Labels: map[string]string{discoveryv1.LabelServiceName: "orders"}},
		Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.5"}, Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue}}},
	}

	api := fake.NewClientset(svc, pod, es)
	b := NewWithClient(api, "test", "apps")
	inv := b.CollectInvestigation(context.Background(), core.ResourceRef{Kind: "services", Namespace: "apps", Name: "orders", UID: "svc-1"}, "", nil)

	pods := findObservation(t, inv, "Selector-matched Pods")
	if missing, _ := core.JSONPointerValue(pods.Payload, "/missing_container_statuses"); missing != float64(1) {
		t.Errorf("missing statuses in Service Pod sample = %v, want 1", missing)
	}
	analysisObs := findObservation(t, inv, "Service routing analysis")
	if !strings.Contains(analysisObs.Payload, "9090") || !strings.Contains(analysisObs.Payload, `"healthy":false`) {
		t.Fatalf("expected targetPort 9090 mismatch in routing analysis: %s", analysisObs.Payload)
	}
	bObj := bundle.Build(inv, "0.3.0-dev", false)
	if !strings.Contains(bObj.SummaryMarkdown, "targets 9090") {
		t.Fatalf("service summary missing port mismatch:\n%s", bObj.SummaryMarkdown)
	}
}

func TestCollectNodeHealthAndNamespaceSnapshot(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "node-1", ResourceVersion: "5"},
		Spec:       corev1.NodeSpec{Unschedulable: true, Taints: []corev1.Taint{{Key: "node.kubernetes.io/memory-pressure", Effect: corev1.TaintEffectNoSchedule}}},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Reason: "KubeletNotReady"},
				{Type: corev1.NodeMemoryPressure, Status: corev1.ConditionTrue, Reason: "KubeletHasInsufficientMemory"},
			},
		},
	}
	evicted := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "evicted-1", Namespace: "apps", UID: "pod-ev-1"},
		Spec:       corev1.PodSpec{NodeName: "worker-1", Containers: []corev1.Container{{Name: "app", Image: "busybox"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodFailed, Reason: "Evicted"},
	}
	warnEv := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: "ev-warn", Namespace: "apps", UID: "ev-w-1"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "evicted-1", Namespace: "apps", UID: "pod-ev-1"},
		Type:           "Warning", Reason: "Evicted", Message: "password=leaked-secret memory low",
	}

	api := fake.NewClientset(node, evicted, warnEv)
	outside := evicted.DeepCopy()
	outside.Namespace, outside.Name, outside.UID = "other", "outside", "other-id"
	api.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, &corev1.PodList{Items: []corev1.Pod{*outside, *evicted}}, nil
	})
	b := NewWithClient(api, "test", "apps")

	nodeInv := b.CollectInvestigation(context.Background(), core.ResourceRef{Kind: "nodes", Name: "worker-1", UID: "node-1"}, "", nil)
	nodeBundle := bundle.Build(nodeInv, "0.3.0-dev", false)
	if !strings.Contains(nodeBundle.SummaryMarkdown, "MemoryPressure=True") || !strings.Contains(nodeBundle.SummaryMarkdown, "unschedulable=true") {
		t.Fatalf("node summary missing pressure/cordon:\n%s", nodeBundle.SummaryMarkdown)
	}

	nsInv := b.CollectInvestigation(context.Background(), core.ResourceRef{Kind: "namespace", Namespace: "apps", Name: "apps"}, "", nil)
	for _, inv := range []*core.Investigation{nodeInv, nsInv} {
		if inv.Outcome.Status != core.StatusPartial || !inv.Outcome.Usable || !strings.Contains(strings.Join(inv.Outcome.Gaps, " "), "container status") {
			t.Errorf("Pod page missing runtime status gap: %+v", inv.Outcome)
		}
		for _, o := range inv.Observations {
			if o.Source == "kubernetes/pods" {
				if strings.Contains(o.Payload, "outside") {
					t.Error("out-of-scope Pod in " + o.Title)
				}
				missing, _ := core.JSONPointerValue(o.Payload, "/missing_container_statuses")
				truncated, _ := core.JSONPointerValue(o.Payload, "/truncated")
				if missing != float64(1) || truncated != false {
					t.Errorf("missing status misreported as truncation: %s", o.Payload)
				}
			}
		}
	}
	if nsInv.Redactions.SecretsRedacted < 1 {
		t.Fatalf("expected redaction stats to count scrubbed event secret, got %+v", nsInv.Redactions)
	}
	nsBundle := bundle.Build(nsInv, "0.3.0-dev", false)
	raw, _ := json.Marshal(nsBundle)
	if strings.Contains(string(raw), "leaked-secret") {
		t.Fatal("secret leaked into namespace bundle")
	}
	if !strings.Contains(nsBundle.SummaryMarkdown, "Namespace incident snapshot") {
		t.Fatalf("unexpected namespace summary:\n%s", nsBundle.SummaryMarkdown)
	}
}

func TestPodSummaryCitesRestartsAndFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reverse bool
		other   int
		reason  string
	}{
		{"app first", false, 0, "OOMKilled"},
		{"sidecar first", true, 0, "OOMKilled"},
		{"after six restart counts", false, 6, "OOMKilled"},
		{"exit 137 alone", false, 0, "Error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "worker", Namespace: "apps", UID: "pod-id"}}
			pod.Status.Phase = corev1.PodRunning
			pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
			for i := 0; i < tc.other; i++ {
				name := fmt.Sprintf("helper-%d", i)
				pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: name})
				pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, corev1.ContainerStatus{Name: name, Ready: true, RestartCount: 1})
			}
			app, sidecar := tc.other, tc.other+1
			names := []string{"app", "sidecar"}
			if tc.reverse {
				app, sidecar = sidecar, app
				names[0], names[1] = names[1], names[0]
			}
			for _, name := range names {
				pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: name})
			}
			pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses,
				corev1.ContainerStatus{Name: "app", Ready: true, RestartCount: 1, LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 1}}},
				corev1.ContainerStatus{Name: "sidecar", Ready: true, RestartCount: 3, LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: tc.reason, ExitCode: 137}}})
			inv := NewWithClient(fake.NewClientset(pod), "lab", "apps").CollectInvestigation(context.Background(), resourceRef("pods", pod.ObjectMeta), "", nil)
			b := bundle.Build(inv, "test", false)
			md := bundle.RenderMarkdown(b, false)
			snapshot := findObservation(t, b.Investigation, "Pod snapshot")
			check := func(pointer, label, claim string, want any) {
				t.Helper()
				for _, c := range b.Investigation.Citations {
					if c.ObservationID != snapshot.ID || c.JSONPointer != pointer {
						continue
					}
					o, ref, ok := b.Investigation.ResolveCitation(c.ID)
					value, found := core.JSONPointerValue(o.Payload, ref.JSONPointer)
					if pointer == "/details/container_status" {
						value, found = core.ResolveJSONPointer(value, "/restarts")
					}
					if !ok || !found || value != want {
						t.Fatalf("citation %s resolved to %v, want %v", pointer, value, want)
					}
					for _, line := range strings.Split(md, "\n") {
						if strings.Contains(line, label) && strings.Contains(line, claim+" ["+c.ID+"]") {
							return
						}
					}
				}
				t.Fatalf("missing cited %s on %s line (%s):\n%s", claim, label, pointer, b.SummaryMarkdown)
			}
			check("/details/container_status", fmt.Sprintf("%d restarts reported", 4+tc.other), "ready.", float64(4+tc.other))
			check(fmt.Sprintf("/details/containers/%d/last_state/terminated/exit_code", app), "Container `app`", "(exit 1)", float64(1))
			check(fmt.Sprintf("/details/containers/%d/last_state/terminated/reason", sidecar), "Container `sidecar`", tc.reason, tc.reason)
			check(fmt.Sprintf("/details/containers/%d/last_state/terminated/exit_code", sidecar), "Container `sidecar`", "(exit 137)", float64(137))
			if tc.reason != "OOMKilled" && strings.Contains(md, "OOMKilled") {
				t.Fatalf("inferred OOM from exit 137: %s", md)
			}
		})
	}
}

func TestCompletedRegularContainersAreNotReportedAsIncomplete(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "worker", Namespace: "apps", UID: "worker-1"}}
	pod.Status.Phase = corev1.PodSucceeded
	for _, name := range []string{"worker", "helper"} {
		pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: name})
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, corev1.ContainerStatus{
			Name: name, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}},
		})
	}
	inv := NewWithClient(fake.NewClientset(pod), "lab", "apps").CollectInvestigation(context.Background(), resourceRef("pods", pod.ObjectMeta), "", nil)
	md := bundle.Build(inv, "test", false).SummaryMarkdown
	if !strings.Contains(md, "Succeeded") || !strings.Contains(md, "2/2 containers, with 0 restarts reported") || strings.Contains(md, "0 were ready or completed") || !isPodHealthy(pod) {
		t.Errorf("completed regular containers misrepresented: %s", md)
	}
}

func TestNegativeRestartCountCannotCancelObservedRestart(t *testing.T) {
	pod := &corev1.Pod{
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}, {Name: "helper"}}},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "app", Ready: true, RestartCount: 1},
				{Name: "helper", Ready: true, RestartCount: -1},
			},
		},
	}
	r := podResource(pod)
	check := func(source string) {
		totals := core.PodContainerTotals(r.Details)
		if totals.Restarts != 1 || totals.Reported != 1 || totals.Complete() || totals.ZeroRestarts() {
			t.Errorf("%s let a malformed count hide a restart: %+v", source, totals)
		}
	}
	check("projected totals")
	row := r.Details["containers"].([]any)[1].(map[string]any)
	if isPodHealthy(pod) || row["restart_count"] != nil || !strings.Contains(r.Summary, "restarts 1 (partial") {
		t.Errorf("invalid restart count presented as known: %s, %v", r.Summary, row)
	}
	delete(r.Details, "container_status")
	row["restart_count"] = float64(-1)
	check("legacy rows")
}

func TestPodContainerTotalsAcrossDetailLimits(t *testing.T) {
	for _, tc := range []struct {
		name          string
		regular, init int
		last          string
		wantHealthy   bool
	}{
		{"regular limit", 20, 0, "restart", false},
		{"beyond regular limit", 21, 0, "restart", false},
		{"beyond init limit", 1, 21, "restart", false},
		{"combined limit", 20, 10, "restart", false},
		{"beyond combined limit", 20, 11, "restart", false},
		{"missing regular", 21, 0, "missing", false},
		{"missing init", 20, 11, "missing", false},
		{"unready regular", 21, 0, "unready", false},
		{"unready init", 20, 11, "unready", false},
		{"observed zero", 20, 0, "ready", true},
		{"observed zero beyond cap", 20, 11, "ready", true},
		{"oversized details", 20, 11, "oversized", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "worker", Namespace: "apps", UID: "worker-1"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
			}
			total := tc.regular + tc.init
			for i := range total {
				name := fmt.Sprintf("worker-%d", i)
				specs, statuses := &pod.Spec.Containers, &pod.Status.ContainerStatuses
				status := corev1.ContainerStatus{Name: name, Ready: true}
				if i >= tc.regular {
					specs, statuses = &pod.Spec.InitContainers, &pod.Status.InitContainerStatuses
					status.Ready = false
					status.State.Terminated = &corev1.ContainerStateTerminated{ExitCode: 0}
				}
				*specs = append(*specs, corev1.Container{Name: name, Image: "worker:1"})
				if tc.last == "oversized" {
					status.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{Message: strings.Repeat("&", 1500)}
				}
				if i == total-1 {
					switch tc.last {
					case "missing":
						continue
					case "unready":
						status.Ready, status.State.Terminated = false, nil
					case "restart", "oversized":
						status.RestartCount = 3
					}
				}
				*statuses = append(*statuses, status)
			}
			inv := NewWithClient(fake.NewClientset(pod), "lab", "apps").CollectInvestigation(context.Background(), resourceRef("pods", pod.ObjectMeta), "", nil)
			b := bundle.Build(inv, "test", false)
			o := findObservation(t, b.Investigation, "Pod snapshot")
			a := bundle.AssessCapture(b.Investigation)
			md := b.SummaryMarkdown
			if a.Healthy != tc.wantHealthy || isPodHealthy(pod) != tc.wantHealthy || strings.Contains(md, "No active failure") != tc.wantHealthy {
				t.Errorf("incorrect health assessment: %+v\n%s", a, md)
			}
			reported, restarts := total, 0
			switch tc.last {
			case "missing":
				reported--
				if a.PodContainers.ZeroRestarts() || !strings.Contains(md, fmt.Sprintf("%d/%d", reported, total)) {
					t.Errorf("missing status presented as known: %s", md)
				}
				pod.Status.Phase = corev1.PodSucceeded
				if isPodHealthy(pod) {
					t.Error("completed Pod with missing statuses treated as having zero restarts")
				}
			case "restart", "oversized":
				restarts = 3
				if a.PodContainers.ZeroRestarts() || !strings.Contains(md, "3 restarts") || strings.Contains(md, "zero container restarts") {
					t.Errorf("lost observed restarts: %s", md)
				}
			}
			raw, _ := core.JSONPointerValue(o.Payload, "/details/container_status")
			totals, _ := raw.(map[string]any)
			if len(o.Payload) > observationByteLimit || totals["expected"] != float64(total) || totals["reported"] != float64(reported) || totals["restarts"] != float64(restarts) {
				t.Fatalf("bad totals or budget: %v, %d bytes", totals, len(o.Payload))
			}
			rows, _ := core.JSONPointerValue(o.Payload, "/details/containers")
			containers, _ := rows.([]any)
			wantRows := min(30, min(20, tc.regular)+min(20, tc.init))
			if tc.last == "oversized" {
				wantRows = 0
			}
			if len(containers) != wantRows || (len(containers) < total && !strings.Contains(strings.Join(inv.Outcome.Gaps, " "), "Pod snapshot")) {
				t.Fatalf("container detail bound or gap: %d/%d, %+v", len(containers), total, inv.Outcome)
			}
			for _, cit := range b.Investigation.Citations {
				if cit.ObservationID == o.ID && cit.JSONPointer == "/details/container_status" && strings.Contains(md, "["+cit.ID+"]") {
					return
				}
			}
			t.Fatalf("no citation to the actual Pod totals: %s", md)
		})
	}
}

func TestPageWithNoRoomForDetails(t *testing.T) {
	c := &captureSession{}
	o := core.Observation{Title: "Pods", Source: "kubernetes/pods", Format: "json"}
	large := strings.Repeat("x", observationByteLimit)
	rows := []core.Resource{{Summary: large}}
	got := c.page(&o, "pods", rows, 1, true, map[string]any{"count": 1})
	value, gap := o.RetainedEvidence()
	count, _ := core.ResolveJSONPointer(value, "/count")
	omitted, _ := core.ResolveJSONPointer(value, "/omitted_count")
	if got == nil || len(got) != 0 || count != float64(1) || omitted != float64(1) || !strings.Contains(gap, "64 KiB") || !strings.Contains(gap, "API") {
		t.Fatalf("aggregate and both reasons for loss must survive: %s, %s", o.Payload, gap)
	}
	got = c.page(&o, "pods", rows, 1, false, map[string]any{"selector": large})
	if got != nil || core.IsSourceObservationUsable(o) || len(o.Payload) > observationByteLimit {
		t.Fatalf("oversized aggregate treated as evidence: %d bytes", len(o.Payload))
	}
}

func TestEventPageRetention(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker", UID: "worker-id"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	for _, tc := range []struct {
		name            string
		count, warnings int
		namespace       bool
	}{
		{"oversized", 30, 30, false},
		{"only warning is last", 30, 1, false},
		{"empty", 0, 0, false},
		{"namespace item and byte caps", 31, 31, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := fake.NewClientset(node)
			events := make([]corev1.Event, tc.count)
			projected := []core.Resource{}
			for i := range events {
				e := &events[i]
				e.Name, e.Namespace, e.UID = fmt.Sprintf("warning-%02d", i), "default", types.UID(fmt.Sprintf("e-%02d", i))
				e.InvolvedObject = corev1.ObjectReference{Kind: "Node", Name: node.Name, UID: node.UID}
				e.Type, e.Reason, e.Message = "Normal", "Scheduled", fmt.Sprintf("%02d", i)+strings.Repeat("x", 1898)
				if i >= tc.count-tc.warnings {
					e.Type, e.Reason = "Warning", "Failed"
				}
				projected = append(projected, eventResource(e))
			}
			api.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) {
				return true, &corev1.EventList{Items: events}, nil
			})
			target, title := core.ResourceRef{Kind: "nodes", Name: node.Name}, "Node events"
			page := map[string]any{"events": projected[:min(len(projected), crashLoopEventLimit)], "matched_count": len(projected), "warning_count": tc.warnings, "truncated": tc.namespace}
			if tc.namespace {
				target, title = core.ResourceRef{Kind: "namespace", Namespace: "default"}, "Namespace Warning events"
			} else {
				page["selector"] = "involvedObject.uid=worker-id"
			}
			full, err := json.Marshal(page)
			if err != nil || (len(full) > observationByteLimit) != (tc.count > 0) {
				t.Fatalf("unexpected pre-cap size %d: %v", len(full), err)
			}
			inv := NewWithClient(api, "lab", "").CollectInvestigation(context.Background(), target, "", nil)
			b := bundle.Build(inv, "test", false)
			o := findObservation(t, b.Investigation, title)
			md := bundle.RenderMarkdown(b, false)
			if strings.Contains(strings.ToLower(strings.Join(o.Notes, " ")), "additional api results") || strings.Contains(md, "additional API results") {
				t.Error("detail loss or an empty page reported as uninspected API results")
			}
			var got struct {
				Events   []core.Resource
				Warnings *int `json:"warning_count"`
				Retained int  `json:"retained_count"`
				Omitted  int  `json:"omitted_count"`
			}
			if err := json.Unmarshal([]byte(o.Payload), &got); err != nil || len(o.Payload) > observationByteLimit || got.Warnings == nil || *got.Warnings != tc.warnings {
				t.Fatalf("page %d -> %d bytes, expected warning_count=%d, got %v: %v\n%s", len(full), len(o.Payload), tc.warnings, got.Warnings, err, md)
			}
			if tc.count == 0 {
				if got.Events == nil || inv.Outcome.Status != core.StatusCompleted || !strings.Contains(md, "0 Warning events") {
					t.Fatalf("lost observed zero: %+v\n%s", inv.Outcome, md)
				}
			} else if got.Retained == 0 || got.Retained != len(got.Events) || got.Omitted <= 0 || got.Omitted+got.Retained != tc.count ||
				!inv.Outcome.Usable || inv.Outcome.Status != core.StatusPartial || len(inv.Outcome.Gaps) == 0 || strings.Contains(md, "No active failure") ||
				!strings.Contains(md, fmt.Sprintf("**%d** Warning", tc.warnings)) {
				t.Fatalf("wrong retention or warning claim: %+v\n%s", inv.Outcome, md)
			}
			for _, cit := range b.Investigation.Citations {
				if cit.ObservationID == o.ID && cit.JSONPointer == "/warning_count" && strings.Contains(md, "["+cit.ID+"]") {
					return
				}
			}
			t.Fatalf("warning claim did not cite its count: %s", md)
		})
	}
}

func isPodHealthy(pod *corev1.Pod) bool {
	return pod != nil && inspectPodContainers(pod).healthy(pod)
}

func TestMissingStatusesBeforePodDetailLimits(t *testing.T) {
	for _, scope := range []struct {
		kind, title, rows string
		limit             int
	}{
		{"namespace", "Namespace Pods", "unhealthy_pods", 20},
		{"jobs", "Job Pods", "pods", 10},
	} {
		for _, tc := range []struct {
			name                                string
			reportFirst, extraContainers, large bool
			missing                             int
		}{
			{name: "all missing", missing: scope.limit + 1},
			{name: "only omitted Pod missing", reportFirst: true, missing: 1},
			{name: "regular and init missing", reportFirst: true, extraContainers: true, missing: 3},
			{name: "byte limit", reportFirst: true, extraContainers: true, large: true, missing: 3},
		} {
			t.Run(scope.kind+"/"+tc.name, func(t *testing.T) {
				job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "batch", UID: "job"}}
				list := &corev1.PodList{}
				if tc.large {
					list.Continue = "unseen"
				}
				for i := 0; i <= scope.limit; i++ {
					name := fmt.Sprintf("pending-%02d", i)
					p := corev1.Pod{
						ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "apps", UID: types.UID(name),
							OwnerReferences: []metav1.OwnerReference{ownerRef("batch/v1", "Job", "batch", "job")}},
						Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
						Status: corev1.PodStatus{Phase: corev1.PodPending},
					}
					if tc.reportFirst && i < scope.limit {
						p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", RestartCount: 1}}
					}
					if tc.extraContainers && i == scope.limit {
						p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: "worker"})
						p.Spec.InitContainers = []corev1.Container{{Name: "setup"}}
					}
					if tc.large {
						p.Status.Message = strings.Repeat("&", 1900)
					}
					list.Items = append(list.Items, p)
				}
				// A server returning extra rows must not inflate the in-scope count.
				outside := list.Items[scope.limit].DeepCopy()
				outside.Namespace = "elsewhere"
				list.Items = append(list.Items, *outside)
				if scope.kind == "jobs" {
					outside.Namespace, outside.OwnerReferences = "apps", nil
					list.Items = append(list.Items, *outside)
				}
				api := fake.NewClientset(job)
				api.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) { return true, list, nil })
				target := core.ResourceRef{Kind: scope.kind, Namespace: "apps", Name: "batch"}
				inv := NewWithClient(api, "lab", "apps").CollectInvestigation(context.Background(), target, "", nil)
				o := findObservation(t, inv, scope.title)
				value, gap := o.RetainedEvidence()
				page, _ := value.(map[string]any)
				rows, _ := page[scope.rows].([]any)
				total, retained := scope.limit+1, len(rows)
				if page["unhealthy_count"] != float64(total) || page["missing_container_statuses"] != float64(tc.missing) ||
					!strings.Contains(gap, fmt.Sprintf("missing container statuses: %d", tc.missing)) {
					t.Errorf("unhealthy=%v missing=%v, want %d and %d, gap=%s", page["unhealthy_count"], page["missing_container_statuses"], total, tc.missing, gap)
				}
				if retained == 0 || (retained < scope.limit) != tc.large || page["retained_count"] != float64(retained) ||
					page["omitted_count"] != float64(total-retained) || (page["more_pages"] == true) != tc.large || (page["byte_limit"] != nil) != tc.large ||
					len(o.Payload) > observationByteLimit || strings.Contains(o.Payload, fmt.Sprintf("pending-%02d", scope.limit)) ||
					!inv.Outcome.Usable || inv.Outcome.Status != core.StatusPartial {
					t.Errorf("unexpected page: retained=%d omitted=%v bytes=%d gap=%s outcome=%+v", retained, page["omitted_count"], len(o.Payload), gap, inv.Outcome)
				}
			})
		}
	}
}

func TestCollectNamespaceSortsUnhealthyBeforeTruncation(t *testing.T) {
	objs := make([]runtime.Object, 0, 40)
	// Add 30 healthy pods first, then 22 pending pods, then 1 severe CrashLoopBackOff pod at the very end.
	for i := 0; i < 30; i++ {
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "healthy-" + string(rune('a'+i%26)) + "-" + string(rune('0'+i/10)) + string(rune('0'+i%10)), Namespace: "apps", UID: types.UID("hp-" + string(rune('0'+i/10)) + string(rune('0'+i%10)))},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "busybox"}}},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: true, RestartCount: 0}},
			},
		})
	}
	for i := 0; i < 22; i++ {
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "pending-" + string(rune('0'+i/10)) + string(rune('0'+i%10)), Namespace: "apps", UID: types.UID("pp-" + string(rune('0'+i/10)) + string(rune('0'+i%10)))},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "busybox"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodPending},
		})
	}
	objs = append(objs, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "critical-crashloop", Namespace: "apps", UID: "crit-1"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "busybox"}}},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: false, RestartCount: 15, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}}},
		},
	})

	b := NewWithClient(fake.NewClientset(objs...), "test", "apps")
	inv := b.CollectInvestigation(context.Background(), core.ResourceRef{Kind: "namespace", Namespace: "apps", Name: "apps"}, "", nil)
	podsObs := findObservation(t, inv, "Namespace Pods")
	if !strings.Contains(podsObs.Payload, `"healthy_count":30`) || !strings.Contains(podsObs.Payload, `"unhealthy_count":23`) {
		t.Fatalf("unexpected namespace pod counts: %s", podsObs.Payload)
	}
	// critical-crashloop must be sorted to the front before the 20-pod cap!
	if !strings.Contains(podsObs.Payload, "critical-crashloop") {
		t.Fatalf("critical CrashLoopBackOff pod was dropped by truncation: %s", podsObs.Payload)
	}
}

func BenchmarkCollectNamespace100Pods(b *testing.B) {
	objs := make([]runtime.Object, 0, 140)
	for i := 0; i < 75; i++ {
		name := "healthy-" + string(rune('0'+i/10)) + string(rune('0'+i%10))
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "apps", UID: types.UID("hp-" + name)},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "busybox:1.37"}}},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: true, RestartCount: 0}},
			},
		})
	}
	for i := 0; i < 25; i++ {
		name := "unhealthy-" + string(rune('0'+i/10)) + string(rune('0'+i%10))
		reason := "ImagePullBackOff"
		if i%3 == 0 {
			reason = "CrashLoopBackOff"
		}
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "apps", UID: types.UID("up-" + name)},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "busybox:1.37"}}},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: false, RestartCount: int32(i + 1), State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason}}}},
			},
		})
	}
	for i := 0; i < 40; i++ {
		name := "ev-" + string(rune('0'+i/10)) + string(rune('0'+i%10))
		objs = append(objs, &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "apps", UID: types.UID("ev-" + name)},
			Type:       "Warning", Reason: "BackOff", Message: "Back-off restarting failed container app in pod " + name,
		})
	}
	backend := NewWithClient(fake.NewClientset(objs...), "test", "apps")
	target := core.ResourceRef{Kind: "namespace", Namespace: "apps", Name: "apps"}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = backend.CollectInvestigation(context.Background(), target, "", nil)
	}
}

func TestCollectNamespaceDoesNotSkipStalledDeploymentRollout(t *testing.T) {
	stalled := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "payments", Namespace: "apps", UID: "dep-stalled", Generation: 2},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr(int32(3))},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration:  2,
			Replicas:            4,
			ReadyReplicas:       3,
			AvailableReplicas:   3,
			UpdatedReplicas:     1,
			UnavailableReplicas: 1,
			Conditions: []appsv1.DeploymentCondition{
				{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "ReplicaSetUpdated"},
				{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue},
			},
		},
	}
	healthy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "apps", UID: "dep-ok", Generation: 2},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr(int32(2))},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration:  2,
			Replicas:            2,
			ReadyReplicas:       2,
			AvailableReplicas:   2,
			UpdatedReplicas:     2,
			UnavailableReplicas: 0,
			Conditions: []appsv1.DeploymentCondition{
				{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable"},
				{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue},
			},
		},
	}

	b := NewWithClient(fake.NewClientset(stalled, healthy), "test", "apps")
	inv := b.CollectInvestigation(context.Background(), core.ResourceRef{Kind: "namespace", Namespace: "apps", Name: "apps"}, "", nil)
	depsObs := findObservation(t, inv, "Namespace Deployments")
	if !strings.Contains(depsObs.Payload, `"available_count":1`) || !strings.Contains(depsObs.Payload, `"degraded_count":1`) || !strings.Contains(depsObs.Payload, `"payments"`) {
		t.Fatalf("stalled rollout Deployment was wrongly classified as healthy: %s", depsObs.Payload)
	}
	res := deploymentResource(stalled)
	if res.Status != "Progressing" || res.Details["unavailable_replicas"] != float64(1) {
		t.Fatalf("stalled Deployment projection unexpected: status=%q details=%+v", res.Status, res.Details)
	}

	// StatefulSet and DaemonSet with incomplete updated replicas must stay Progressing.
	stalledSTS := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "apps", UID: "sts-stalled", Generation: 2},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr(int32(3))},
		Status:     appsv1.StatefulSetStatus{ObservedGeneration: 2, ReadyReplicas: 3, UpdatedReplicas: 1},
	}
	if got := statefulSetResource(stalledSTS); got.Status != "Progressing" {
		t.Fatalf("stalled StatefulSet marked %q, want Progressing", got.Status)
	}
	stalledDS := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "apps", UID: "ds-stalled", Generation: 2},
		Status:     appsv1.DaemonSetStatus{ObservedGeneration: 2, DesiredNumberScheduled: 3, NumberReady: 3, UpdatedNumberScheduled: 1, NumberUnavailable: 0},
	}
	if got := daemonSetResource(stalledDS); got.Status != "Progressing" {
		t.Fatalf("stalled DaemonSet marked %q, want Progressing", got.Status)
	}
}

func TestBoundedLogPayloadDoesNotWipeOnLeadingInvalidUTF8(t *testing.T) {
	// Leading invalid UTF-8 byte followed by >16 KB of valid ASCII without C0/C1 controls.
	raw := "\xfe" + strings.Repeat("a", logBytes+1024)
	obs := core.Observation{Format: "log"}
	got, stats := boundedLogPayloadWithStats(raw, &obs)
	if !utf8.ValidString(got) || len(got) > logBytes || len(got) < logBytes-64 || stats.Truncations < 1 {
		t.Fatalf("leading invalid UTF-8 broke log bounding: len=%d valid=%v stats=%+v", len(got), utf8.ValidString(got), stats)
	}
}
