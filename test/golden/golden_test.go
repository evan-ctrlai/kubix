package golden_test

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/kube"
)

var updateGolden = flag.Bool("update", false, "update golden snapshot files under test/golden/testdata")

const goldenKubixVersion = "0.3.0-golden"

var fixedBaseTime = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

// localOffsetPattern catches non-UTC RFC3339 offsets (e.g. "-05:00" or "+02:00")
// that would cause cross-timezone snapshot drift.
var localOffsetPattern = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}`)

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func newFixtureBackend(t *testing.T, contextName, namespace string, handler http.Handler) *kube.Backend {
	t.Helper()
	api, err := kubernetes.NewForConfig(&rest.Config{
		Host:      "http://kubix-golden.local",
		QPS:       1000,
		Burst:     1000,
		Transport: handlerRoundTripper{handler: handler},
	})
	if err != nil {
		t.Fatalf("create kubernetes client: %v", err)
	}
	return kube.NewWithClient(api, contextName, namespace)
}

func controllerRef(apiVersion, kind, name, uid string) metav1.OwnerReference {
	yes := true
	return metav1.OwnerReference{
		APIVersion: apiVersion,
		Kind:       kind,
		Name:       name,
		UID:        types.UID(uid),
		Controller: &yes,
	}
}

func writeJSON(w http.ResponseWriter, obj any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(obj)
}

func writeStatus(w http.ResponseWriter, code int, reason metav1.StatusReason, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(metav1.Status{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
		Status:   "Failure",
		Code:     int32(code),
		Reason:   reason,
		Message:  message,
	})
}

func normalizeInvestigation(inv *core.Investigation, fixedID string) {
	inv.ID = fixedID
	inv.StartedAt = fixedBaseTime
	for i := range inv.Observations {
		inv.Observations[i].CapturedAt = fixedBaseTime.Add(time.Duration(i+1) * time.Second)
	}
	inv.FinishedAt = fixedBaseTime.Add(time.Duration(len(inv.Observations)+1) * time.Second)
}

type goldenScenario struct {
	name      string
	fixedID   string
	target    core.ResourceRef
	build     func(t *testing.T) *kube.Backend
	verifyInv func(t *testing.T, b bundle.Bundle, jsonStr, mdStr string)
}

func scenarioCrashLoop() goldenScenario {
	const ns = "payments"
	tCreated := metav1.NewTime(time.Date(2026, 12, 17, 11, 30, 0, 0, time.UTC))
	tTerm := metav1.NewTime(time.Date(2026, 12, 17, 11, 58, 0, 0, time.UTC))
	replicas := int32(1)

	return goldenScenario{
		name:    "crashloop",
		fixedID: "pod-golden-crashloop",
		target:  core.ResourceRef{Kind: "pods", Namespace: ns, Name: "checkout-7d9b6-x2k9p", UID: "uid-pod-checkout"},
		build: func(t *testing.T) *kube.Backend {
			pod := &corev1.Pod{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "checkout-7d9b6-x2k9p", Namespace: ns, UID: "uid-pod-checkout", ResourceVersion: "410",
					CreationTimestamp: tCreated,
					Labels:            map[string]string{"app": "checkout", "pod-template-hash": "7d9b6"},
					OwnerReferences:   []metav1.OwnerReference{controllerRef("apps/v1", "ReplicaSet", "checkout-7d9b6", "uid-rs-checkout")},
				},
				Spec: corev1.PodSpec{
					NodeName:      "worker-01",
					RestartPolicy: corev1.RestartPolicyAlways,
					Containers: []corev1.Container{{
						Name:  "checkout",
						Image: "registry.example.internal/checkout:2.4.0",
						Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP}},
					}},
				},
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					Conditions: []corev1.PodCondition{
						{Type: corev1.PodScheduled, Status: corev1.ConditionTrue, LastTransitionTime: tCreated},
						{Type: corev1.PodReady, Status: corev1.ConditionFalse, Reason: "ContainersNotReady", Message: "containers with unready status: [checkout]", LastTransitionTime: tTerm},
					},
					ContainerStatuses: []corev1.ContainerStatus{{
						Name: "checkout", Ready: false, RestartCount: 12, ContainerID: "containerd://checkout-c12",
						State: corev1.ContainerState{
							Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: "back-off 5m0s restarting failed container=checkout pod=checkout-7d9b6-x2k9p_payments"},
						},
						LastTerminationState: corev1.ContainerState{
							Terminated: &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 1, StartedAt: tCreated, FinishedAt: tTerm, ContainerID: "containerd://checkout-c11"},
						},
					}},
				},
			}
			rs := &appsv1.ReplicaSet{
				TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSet"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "checkout-7d9b6", Namespace: ns, UID: "uid-rs-checkout", ResourceVersion: "411",
					CreationTimestamp: tCreated,
					Annotations:       map[string]string{"deployment.kubernetes.io/revision": "7"},
					OwnerReferences:   []metav1.OwnerReference{controllerRef("apps/v1", "Deployment", "checkout", "uid-dep-checkout")},
				},
				Spec:   appsv1.ReplicaSetSpec{Replicas: &replicas, Template: corev1.PodTemplateSpec{Spec: pod.Spec}},
				Status: appsv1.ReplicaSetStatus{Replicas: 1, ReadyReplicas: 0, AvailableReplicas: 0, ObservedGeneration: 1},
			}
			dep := &appsv1.Deployment{
				TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "checkout", Namespace: ns, UID: "uid-dep-checkout", Generation: 7, ResourceVersion: "412",
					CreationTimestamp: tCreated,
				},
				Spec: appsv1.DeploymentSpec{Replicas: &replicas, Template: corev1.PodTemplateSpec{Spec: pod.Spec}},
				Status: appsv1.DeploymentStatus{
					Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 0, AvailableReplicas: 0, UnavailableReplicas: 1, ObservedGeneration: 7,
				},
			}
			events := &corev1.EventList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "EventList"},
				ListMeta: metav1.ListMeta{ResourceVersion: "413"},
				Items: []corev1.Event{{
					ObjectMeta:     metav1.ObjectMeta{Name: "checkout-backoff", Namespace: ns, UID: "uid-ev-checkout", CreationTimestamp: tTerm},
					InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: pod.Name, Namespace: ns, UID: pod.UID},
					Type:           "Warning", Reason: "BackOff", Message: "Back-off restarting failed container checkout in pod checkout-7d9b6-x2k9p_payments", Count: 12, LastTimestamp: tTerm,
				}},
			}

			mux := http.NewServeMux()
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods/"+pod.Name+"/log", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				if r.URL.Query().Get("previous") == "true" {
					_, _ = io.WriteString(w, "2026-12-17T11:57:58Z INFO checkout starting version=2.4.0\n2026-12-17T11:57:59Z FATAL: required setting DATABASE_URL is missing\n2026-12-17T11:57:59Z application exiting with code 1\n")
					return
				}
				_, _ = io.WriteString(w, "2026-12-17T11:59:00Z INFO checkout starting version=2.4.0\n2026-12-17T11:59:01Z FATAL: required setting DATABASE_URL is missing\n")
			})
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods/"+pod.Name, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, pod) })
			mux.HandleFunc("/apis/apps/v1/namespaces/"+ns+"/replicasets/"+rs.Name, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, rs) })
			mux.HandleFunc("/apis/apps/v1/namespaces/"+ns+"/deployments/"+dep.Name, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, dep) })
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/events", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, events) })
			return newFixtureBackend(t, "prod-us", ns, mux)
		},
		verifyInv: func(t *testing.T, b bundle.Bundle, jsonStr, mdStr string) {
			if bundle.IsHealthyCapture(b.Investigation) {
				t.Errorf("crashloop must not be reported healthy")
			}
			for _, want := range []string{"CrashLoopBackOff", "DATABASE_URL", "checkout-7d9b6", "BackOff"} {
				if !strings.Contains(mdStr, want) {
					t.Errorf("crashloop markdown missing %q:\n%s", want, mdStr)
				}
			}
		},
	}
}

func scenarioOOMKilled() goldenScenario {
	return oomKilledScenario(0, "", false)
}

func oomKilledScenario(completedInit int, initReason string, cordoned bool) goldenScenario {
	const ns = "batch"
	tCreated := metav1.NewTime(time.Date(2026, 12, 17, 11, 45, 0, 0, time.UTC))
	tTerm := metav1.NewTime(time.Date(2026, 12, 17, 11, 57, 0, 0, time.UTC))
	completions := int32(1)
	backoff := int32(3)

	return goldenScenario{
		name:    "oomkilled",
		fixedID: "pod-golden-oomkilled",
		target:  core.ResourceRef{Kind: "pods", Namespace: ns, Name: "nightly-rollup-9f4c2", UID: "uid-pod-oom"},
		build: func(t *testing.T) *kube.Backend {
			pod := &corev1.Pod{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "nightly-rollup-9f4c2", Namespace: ns, UID: "uid-pod-oom", ResourceVersion: "510",
					CreationTimestamp: tCreated,
					Labels:            map[string]string{"job-name": "nightly-rollup-20261217"},
					OwnerReferences:   []metav1.OwnerReference{controllerRef("batch/v1", "Job", "nightly-rollup-20261217", "uid-job-rollup")},
				},
				Spec: corev1.PodSpec{
					NodeName:      "node-mem-01",
					RestartPolicy: corev1.RestartPolicyOnFailure,
					Containers: []corev1.Container{{
						Name:  "worker",
						Image: "registry.example.internal/rollup:1.9.0",
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("250m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
							Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("500m"), corev1.ResourceMemory: resource.MustParse("128Mi")},
						},
					}},
				},
				Status: corev1.PodStatus{
					Phase: corev1.PodFailed,
					ContainerStatuses: []corev1.ContainerStatus{{
						Name: "worker", Ready: false, RestartCount: 3, ContainerID: "containerd://worker-c3",
						State: corev1.ContainerState{
							Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137, StartedAt: tCreated, FinishedAt: tTerm, ContainerID: "containerd://worker-c3"},
						},
						LastTerminationState: corev1.ContainerState{
							Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137, StartedAt: tCreated, FinishedAt: tTerm, ContainerID: "containerd://worker-c2"},
						},
					}},
				},
			}
			for i := range completedInit {
				name := fmt.Sprintf("setup-%d", i)
				pod.Spec.InitContainers = append(pod.Spec.InitContainers, corev1.Container{Name: name, Image: "init:1"})
				pod.Status.InitContainerStatuses = append(pod.Status.InitContainerStatuses, corev1.ContainerStatus{
					Name: name, Ready: true,
					State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: initReason, ExitCode: 0}},
				})
			}
			job := &batchv1.Job{
				TypeMeta: metav1.TypeMeta{APIVersion: "batch/v1", Kind: "Job"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "nightly-rollup-20261217", Namespace: ns, UID: "uid-job-rollup", ResourceVersion: "511",
					CreationTimestamp: tCreated,
					OwnerReferences:   []metav1.OwnerReference{controllerRef("batch/v1", "CronJob", "nightly-rollup", "uid-cj-rollup")},
				},
				Spec:   batchv1.JobSpec{Completions: &completions, BackoffLimit: &backoff, Template: corev1.PodTemplateSpec{Spec: pod.Spec}},
				Status: batchv1.JobStatus{Active: 0, Succeeded: 0, Failed: 3},
			}
			cj := &batchv1.CronJob{
				TypeMeta: metav1.TypeMeta{APIVersion: "batch/v1", Kind: "CronJob"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "nightly-rollup", Namespace: ns, UID: "uid-cj-rollup", ResourceVersion: "512",
					CreationTimestamp: tCreated,
				},
				Spec:   batchv1.CronJobSpec{Schedule: "0 2 * * *", ConcurrencyPolicy: batchv1.ForbidConcurrent},
				Status: batchv1.CronJobStatus{LastScheduleTime: &tCreated},
			}
			node := &corev1.Node{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "node-mem-01", UID: "uid-node-mem-01", ResourceVersion: "513",
					CreationTimestamp: tCreated,
				},
				Spec: corev1.NodeSpec{Unschedulable: cordoned},
				Status: corev1.NodeStatus{
					Capacity:    corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("4"), corev1.ResourceMemory: resource.MustParse("16Gi"), corev1.ResourcePods: resource.MustParse("110")},
					Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("3800m"), corev1.ResourceMemory: resource.MustParse("15Gi"), corev1.ResourcePods: resource.MustParse("110")},
					NodeInfo:    corev1.NodeSystemInfo{KubeletVersion: "v1.32.1"},
					Conditions: []corev1.NodeCondition{
						{Type: corev1.NodeReady, Status: corev1.ConditionTrue, Reason: "KubeletReady", LastTransitionTime: tCreated},
						{Type: corev1.NodeMemoryPressure, Status: corev1.ConditionTrue, Reason: "KubeletHasInsufficientMemory", Message: "kubelet has insufficient memory available", LastTransitionTime: tTerm},
					},
				},
			}
			events := &corev1.EventList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "EventList"},
				ListMeta: metav1.ListMeta{ResourceVersion: "514"},
				Items: []corev1.Event{{
					ObjectMeta:     metav1.ObjectMeta{Name: "oom-ev-1", Namespace: ns, UID: "uid-ev-oom", CreationTimestamp: tTerm},
					InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: pod.Name, Namespace: ns, UID: pod.UID},
					Type:           "Warning", Reason: "OOMKilling", Message: "Memory cgroup out of memory: Killed process 42 (worker) total-vm:256000kB", Count: 3, LastTimestamp: tTerm,
				}},
			}

			mux := http.NewServeMux()
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods/"+pod.Name+"/log", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				if r.URL.Query().Get("previous") == "true" {
					_, _ = io.WriteString(w, "2026-12-17T11:56:50Z INFO loading partition 2026-12-17\n2026-12-17T11:56:59Z FATAL: memory allocation failed near 128Mi limit\n")
					return
				}
				_, _ = io.WriteString(w, "2026-12-17T11:57:00Z INFO loading partition 2026-12-17\n")
			})
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods/"+pod.Name, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, pod) })
			mux.HandleFunc("/apis/batch/v1/namespaces/"+ns+"/jobs/"+job.Name, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, job) })
			mux.HandleFunc("/apis/batch/v1/namespaces/"+ns+"/cronjobs/"+cj.Name, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, cj) })
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/events", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, events) })
			mux.HandleFunc("/api/v1/nodes/"+node.Name, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, node) })
			return newFixtureBackend(t, "prod-us", ns, mux)
		},
		verifyInv: func(t *testing.T, b bundle.Bundle, jsonStr, mdStr string) {
			if bundle.IsHealthyCapture(b.Investigation) {
				t.Errorf("oomkilled must not be reported healthy")
			}
			for _, want := range []string{"OOMKilled", "exit 137", "128Mi", "MemoryPressure=True", "nightly-rollup"} {
				if !strings.Contains(mdStr, want) {
					t.Errorf("oomkilled markdown missing %q:\n%s", want, mdStr)
				}
			}
		},
	}
}

func TestCompletedInitDoesNotDisplaceOOMDiagnostics(t *testing.T) {
	for _, reason := range []string{"Completed", ""} {
		t.Run("reason="+reason, func(t *testing.T) {
			checkOOMDiagnostics(t, oomKilledScenario(3, reason, true))
		})
	}
}

func checkOOMDiagnostics(t *testing.T, sc goldenScenario) {
	t.Helper()
	inv := sc.build(t).CollectInvestigation(context.Background(), sc.target, "", nil)
	b := bundle.Build(inv, goldenKubixVersion, false)
	_, body, ok := strings.Cut(bundle.RenderMarkdown(b, false), "**Captured observations**\n")
	facts, _, _ := strings.Cut(body, "\n\n")
	if !ok || strings.Count(facts, "\n") >= 8 {
		t.Fatalf("expected bounded captured observations:\n%s", facts)
	}
	const fatal = "2026-12-17T11:56:59Z FATAL: memory allocation failed near 128Mi limit"
	for _, tc := range []struct {
		label, claim, pointer string
		want                  any
	}{
		{"3 restarts reported", "3/3 reporting init containers were ready or completed.", "/details/container_status", float64(3)},
		{"Container `worker`", "OOMKilled", "/details/containers/0/state/terminated/reason", "OOMKilled"},
		{"Container `worker`", "(exit 137)", "/details/containers/0/state/terminated/exit_code", float64(137)},
		{"is cordoned", "(`unschedulable=true`).", "/details/unschedulable", true},
		{"MemoryPressure=True", "(KubeletHasInsufficientMemory).", "/details/conditions/1/reason", "KubeletHasInsufficientMemory"},
		{"Previous logs · worker", "`" + fatal + "`.", "", fatal},
	} {
		var id string
		for line := range strings.SplitSeq(facts, "\n") {
			if _, tail, found := strings.Cut(line, tc.claim+" ["); found && strings.Contains(line, tc.label) {
				id, _, _ = strings.Cut(tail, "]")
				break
			}
		}
		o, c, found := b.Investigation.ResolveCitation(id)
		if !found || c.JSONPointer != tc.pointer {
			t.Errorf("missing or wrong citation for %q (%s):\n%s", tc.label, tc.claim, facts)
			continue
		}
		if tc.pointer == "" {
			if o.Title != tc.label || o.Source != "kubernetes/pods/log" || c.LineStart != 2 || c.LineEnd != 2 ||
				strings.Split(o.Payload, "\n")[c.LineStart-1] != tc.want {
				t.Errorf("wrong log source or line: %s %+v", o.Title, c)
			}
			continue
		}
		value, _ := core.JSONPointerValue(o.Payload, c.JSONPointer)
		switch tc.pointer {
		case "/details/container_status":
			value, _ = core.ResolveJSONPointer(value, "/restarts")
		case "/details/conditions/1/reason":
			kind, _ := core.JSONPointerValue(o.Payload, "/details/conditions/1/type")
			status, _ := core.JSONPointerValue(o.Payload, "/details/conditions/1/status")
			if kind != "MemoryPressure" || status != "True" {
				t.Errorf("cited condition was %v=%v", kind, status)
			}
		}
		if value != tc.want {
			t.Errorf("%s for %q resolved to %v, want %v", id, tc.label, value, tc.want)
		}
	}
}

func TestCompletedInitUsesRemainingContainerAllowance(t *testing.T) {
	sc := oomKilledScenario(4, "Completed", false)
	inv := sc.build(t).CollectInvestigation(context.Background(), sc.target, "", nil)
	podOnly := core.NewInvestigation(inv.Context, inv.Namespace, sc.target)
	podOnly.AddObservation(inv.Observations[0])
	md := bundle.RenderMarkdown(bundle.Build(podOnly, goldenKubixVersion, false), false)
	for _, name := range []string{"worker", "setup-0", "setup-1", "setup-2"} {
		_, rest, ok := strings.Cut(md, "`"+name+"`")
		if !ok {
			t.Fatalf("missing or out-of-order container %q", name)
		}
		md = rest
	}
	if strings.Contains(md, "`setup-3`") {
		t.Fatal("completed init containers exceeded the four-container allowance")
	}
}

func scenarioStalledRollout() goldenScenario {
	const ns = "payments"
	tOld := metav1.NewTime(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	tNew := metav1.NewTime(time.Date(2026, 12, 17, 11, 55, 0, 0, time.UTC))
	replicas2 := int32(2)
	replicas1 := int32(1)
	maxUnavail := intstr.FromInt32(0)
	maxSurge := intstr.FromInt32(1)

	return goldenScenario{
		name:    "stalled-rollout",
		fixedID: "deployment-golden-stalled-rollout",
		target:  core.ResourceRef{Kind: "deployments", Namespace: ns, Name: "payments-api", UID: "uid-dep-payments"},
		build: func(t *testing.T) *kube.Backend {
			dep := &appsv1.Deployment{
				TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "payments-api", Namespace: ns, UID: "uid-dep-payments", Generation: 4, ResourceVersion: "610",
					CreationTimestamp: tOld,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: &replicas2,
					Strategy: appsv1.DeploymentStrategy{
						Type: appsv1.RollingUpdateDeploymentStrategyType,
						RollingUpdate: &appsv1.RollingUpdateDeployment{
							MaxUnavailable: &maxUnavail,
							MaxSurge:       &maxSurge,
						},
					},
					Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "payments-api"}},
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "payments-api"}},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{{Name: "api", Image: "registry.example.internal/payments:v4.2.0"}},
						},
					},
				},
				// Classic maxUnavailable=0, maxSurge=1 stalled rollout: old 2 pods stay Ready/Available
				// while the 1 new surge pod fails and blocks rollout completion.
				Status: appsv1.DeploymentStatus{
					ObservedGeneration:  4,
					Replicas:            3,
					UpdatedReplicas:     1,
					ReadyReplicas:       2,
					AvailableReplicas:   2,
					UnavailableReplicas: 1,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue, Reason: "MinimumReplicasAvailable", Message: "Deployment has minimum availability.", LastTransitionTime: tOld},
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "ReplicaSetUpdated", Message: `ReplicaSet "payments-api-rev4" is progressing.`, LastTransitionTime: tNew},
					},
				},
			}
			rsNew := &appsv1.ReplicaSet{
				TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSet"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "payments-api-rev4", Namespace: ns, UID: "uid-rs-rev4", ResourceVersion: "611",
					CreationTimestamp: tNew,
					Labels:            map[string]string{"app": "payments-api", "pod-template-hash": "rev4"},
					Annotations:       map[string]string{"deployment.kubernetes.io/revision": "4"},
					OwnerReferences:   []metav1.OwnerReference{controllerRef("apps/v1", "Deployment", "payments-api", "uid-dep-payments")},
				},
				Spec: appsv1.ReplicaSetSpec{
					Replicas: &replicas1,
					Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "payments-api", "pod-template-hash": "rev4"}},
					Template: dep.Spec.Template,
				},
				Status: appsv1.ReplicaSetStatus{Replicas: 1, ReadyReplicas: 0, AvailableReplicas: 0, ObservedGeneration: 1},
			}
			rsOld := &appsv1.ReplicaSet{
				TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSet"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "payments-api-rev3", Namespace: ns, UID: "uid-rs-rev3", ResourceVersion: "605",
					CreationTimestamp: tOld,
					Labels:            map[string]string{"app": "payments-api", "pod-template-hash": "rev3"},
					Annotations:       map[string]string{"deployment.kubernetes.io/revision": "3"},
					OwnerReferences:   []metav1.OwnerReference{controllerRef("apps/v1", "Deployment", "payments-api", "uid-dep-payments")},
				},
				Spec: appsv1.ReplicaSetSpec{
					Replicas: &replicas2,
					Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "payments-api", "pod-template-hash": "rev3"}},
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "registry.example.internal/payments:v4.1.0"}}},
					},
				},
				Status: appsv1.ReplicaSetStatus{Replicas: 2, ReadyReplicas: 2, AvailableReplicas: 2, ObservedGeneration: 1},
			}
			oldPod1 := corev1.Pod{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "payments-api-rev3-aa111", Namespace: ns, UID: "uid-pod-old-1", ResourceVersion: "606",
					CreationTimestamp: tOld,
					Labels:            map[string]string{"app": "payments-api", "pod-template-hash": "rev3"},
					OwnerReferences:   []metav1.OwnerReference{controllerRef("apps/v1", "ReplicaSet", "payments-api-rev3", "uid-rs-rev3")},
				},
				Spec:   corev1.PodSpec{NodeName: "worker-01", Containers: []corev1.Container{{Name: "api", Image: "registry.example.internal/payments:v4.1.0"}}},
				Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "api", Ready: true, RestartCount: 0}}},
			}
			oldPod2 := corev1.Pod{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "payments-api-rev3-bb222", Namespace: ns, UID: "uid-pod-old-2", ResourceVersion: "607",
					CreationTimestamp: tOld,
					Labels:            map[string]string{"app": "payments-api", "pod-template-hash": "rev3"},
					OwnerReferences:   []metav1.OwnerReference{controllerRef("apps/v1", "ReplicaSet", "payments-api-rev3", "uid-rs-rev3")},
				},
				Spec:   corev1.PodSpec{NodeName: "worker-02", Containers: []corev1.Container{{Name: "api", Image: "registry.example.internal/payments:v4.1.0"}}},
				Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "api", Ready: true, RestartCount: 0}}},
			}
			surgePod := corev1.Pod{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "payments-api-rev4-surge1", Namespace: ns, UID: "uid-pod-surge-1", ResourceVersion: "612",
					CreationTimestamp: tNew,
					Labels:            map[string]string{"app": "payments-api", "pod-template-hash": "rev4"},
					OwnerReferences:   []metav1.OwnerReference{controllerRef("apps/v1", "ReplicaSet", "payments-api-rev4", "uid-rs-rev4")},
				},
				Spec: corev1.PodSpec{NodeName: "worker-02", Containers: []corev1.Container{{Name: "api", Image: "registry.example.internal/payments:v4.2.0"}}},
				Status: corev1.PodStatus{
					Phase: corev1.PodPending,
					ContainerStatuses: []corev1.ContainerStatus{{
						Name: "api", Ready: false, RestartCount: 0,
						State: corev1.ContainerState{
							Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: `Back-off pulling image "registry.example.internal/payments:v4.2.0"`},
						},
					}},
				},
			}
			allEvents := []corev1.Event{
				{
					ObjectMeta:     metav1.ObjectMeta{Name: "ev-dep-scale", Namespace: ns, UID: "uid-ev-dep-1", CreationTimestamp: tNew},
					InvolvedObject: corev1.ObjectReference{Kind: "Deployment", Name: dep.Name, Namespace: ns, UID: dep.UID},
					Type:           "Normal", Reason: "ScalingReplicaSet", Message: "Scaled up replica set payments-api-rev4 to 1", Count: 1, LastTimestamp: tNew,
				},
				{
					ObjectMeta:     metav1.ObjectMeta{Name: "ev-rs-create", Namespace: ns, UID: "uid-ev-rs-1", CreationTimestamp: tNew},
					InvolvedObject: corev1.ObjectReference{Kind: "ReplicaSet", Name: rsNew.Name, Namespace: ns, UID: rsNew.UID},
					Type:           "Normal", Reason: "SuccessfulCreate", Message: "Created pod: payments-api-rev4-surge1", Count: 1, LastTimestamp: tNew,
				},
				{
					ObjectMeta:     metav1.ObjectMeta{Name: "ev-surge-pull", Namespace: ns, UID: "uid-ev-surge-1", CreationTimestamp: tNew},
					InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: surgePod.Name, Namespace: ns, UID: surgePod.UID},
					Type:           "Warning", Reason: "Failed", Message: `Failed to pull image "registry.example.internal/payments:v4.2.0": manifest unknown`, Count: 4, LastTimestamp: tNew,
				},
			}

			mux := http.NewServeMux()
			mux.HandleFunc("/apis/apps/v1/namespaces/"+ns+"/deployments/"+dep.Name, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, dep) })
			mux.HandleFunc("/apis/apps/v1/namespaces/"+ns+"/replicasets", func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, &appsv1.ReplicaSetList{
					TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSetList"},
					ListMeta: metav1.ListMeta{ResourceVersion: "613"},
					Items:    []appsv1.ReplicaSet{*rsOld, *rsNew},
				})
			})
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods", func(w http.ResponseWriter, r *http.Request) {
				sel := r.URL.Query().Get("labelSelector")
				items := []corev1.Pod{oldPod1, oldPod2, surgePod}
				if strings.Contains(sel, "pod-template-hash=rev4") {
					items = []corev1.Pod{surgePod}
				}
				writeJSON(w, &corev1.PodList{
					TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
					ListMeta: metav1.ListMeta{ResourceVersion: "614"},
					Items:    items,
				})
			})
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/events", func(w http.ResponseWriter, r *http.Request) {
				fs := r.URL.Query().Get("fieldSelector")
				filtered := make([]corev1.Event, 0, len(allEvents))
				for _, ev := range allEvents {
					if fs == "" || fs == "involvedObject.uid="+string(ev.InvolvedObject.UID) {
						filtered = append(filtered, ev)
					}
				}
				writeJSON(w, &corev1.EventList{
					TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "EventList"},
					ListMeta: metav1.ListMeta{ResourceVersion: "615"},
					Items:    filtered,
				})
			})
			return newFixtureBackend(t, "prod-us", ns, mux)
		},
		verifyInv: func(t *testing.T, b bundle.Bundle, jsonStr, mdStr string) {
			if bundle.IsHealthyCapture(b.Investigation) {
				t.Errorf("stalled maxUnavailable=0/maxSurge=1 rollout must NOT be reported healthy")
			}
			// Deployment status must be Progressing, never Available, when updated_replicas < desired_replicas
			// and unavailable_replicas > 0 even while old pods remain Ready/Available.
			if strings.Contains(mdStr, "was **Available**") {
				t.Errorf("stalled rollout was falsely reported as Available:\n%s", mdStr)
			}
			for _, want := range []string{"**Progressing**", "Ready 2/2 | updated 1", "manifest unknown"} {
				if !strings.Contains(mdStr, want) {
					t.Errorf("stalled-rollout markdown missing %q:\n%s", want, mdStr)
				}
			}
			var foundSurgePod bool
			for _, obs := range b.Investigation.Observations {
				if obs.Title == "Deployment child Pods" {
					if cnt, ok := core.JSONPointerValue(obs.Payload, "/unhealthy_count"); ok && cnt == float64(1) && strings.Contains(obs.Payload, "payments-api-rev4-surge1") {
						foundSurgePod = true
					}
				}
			}
			if !foundSurgePod {
				t.Errorf("stalled-rollout JSON missing failing surge pod details (unhealthy_count=1, payments-api-rev4-surge1)")
			}
		},
	}
}

func scenarioRBAC403Degraded() goldenScenario {
	const ns = "payments"
	tCreated := metav1.NewTime(time.Date(2026, 12, 17, 11, 40, 0, 0, time.UTC))
	tTerm := metav1.NewTime(time.Date(2026, 12, 17, 11, 56, 0, 0, time.UTC))

	return goldenScenario{
		name:    "rbac-403-degraded",
		fixedID: "pod-golden-rbac-403-degraded",
		target:  core.ResourceRef{Kind: "pods", Namespace: ns, Name: "billing-5f8d9-k9m2p", UID: "uid-pod-billing"},
		build: func(t *testing.T) *kube.Backend {
			pod := &corev1.Pod{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "billing-5f8d9-k9m2p", Namespace: ns, UID: "uid-pod-billing", ResourceVersion: "710",
					CreationTimestamp: tCreated,
					Labels:            map[string]string{"app": "billing"},
					OwnerReferences:   []metav1.OwnerReference{controllerRef("apps/v1", "ReplicaSet", "billing-5f8d9", "uid-rs-billing")},
				},
				Spec: corev1.PodSpec{
					NodeName: "worker-restricted-02",
					Containers: []corev1.Container{{
						Name:  "billing",
						Image: "registry.example.internal/billing:3.1.0",
						Resources: corev1.ResourceRequirements{
							Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")},
						},
					}},
				},
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					ContainerStatuses: []corev1.ContainerStatus{{
						Name: "billing", Ready: false, RestartCount: 5, ContainerID: "containerd://billing-c5",
						State: corev1.ContainerState{
							Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: "back-off 1m20s restarting failed container"},
						},
						LastTerminationState: corev1.ContainerState{
							Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137, StartedAt: tCreated, FinishedAt: tTerm, ContainerID: "containerd://billing-c4"},
						},
					}},
				},
			}

			mux := http.NewServeMux()
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods/"+pod.Name+"/log", func(w http.ResponseWriter, r *http.Request) {
				writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, "internal-rbac-secret-must-not-leak: pods/log forbidden")
			})
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods/"+pod.Name, func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, pod)
			})
			mux.HandleFunc("/apis/apps/v1/namespaces/"+ns+"/replicasets/billing-5f8d9", func(w http.ResponseWriter, r *http.Request) {
				writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, "internal-rbac-secret-must-not-leak: replicasets forbidden")
			})
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/events", func(w http.ResponseWriter, r *http.Request) {
				writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, "internal-rbac-secret-must-not-leak: events forbidden")
			})
			mux.HandleFunc("/api/v1/nodes/worker-restricted-02", func(w http.ResponseWriter, r *http.Request) {
				writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, "internal-rbac-secret-must-not-leak: nodes forbidden")
			})
			return newFixtureBackend(t, "restricted-prod", ns, mux)
		},
		verifyInv: func(t *testing.T, b bundle.Bundle, jsonStr, mdStr string) {
			if bundle.IsHealthyCapture(b.Investigation) {
				t.Errorf("rbac-403-degraded must not be reported healthy")
			}
			if strings.Contains(jsonStr, "internal-rbac-secret-must-not-leak") || strings.Contains(mdStr, "internal-rbac-secret-must-not-leak") {
				t.Errorf("raw 403 server body leaked into bundle or markdown")
			}
			for _, want := range []string{"CrashLoopBackOff", "OOMKilled", "403", "**Gaps and limits**", "previous-log"} {
				if !strings.Contains(mdStr, want) {
					t.Errorf("rbac-403-degraded markdown missing %q:\n%s", want, mdStr)
				}
			}
		},
	}
}

func scenarioNamespaceSnapshot() goldenScenario {
	const ns = "payments"
	tCreated := metav1.NewTime(time.Date(2026, 12, 17, 11, 30, 0, 0, time.UTC))
	tWarn := metav1.NewTime(time.Date(2026, 12, 17, 11, 58, 0, 0, time.UTC))
	replicas2 := int32(2)

	return goldenScenario{
		name:    "namespace-snapshot",
		fixedID: "namespace-golden-payments",
		target:  core.ResourceRef{Kind: "namespace", Namespace: ns, Name: ns},
		build: func(t *testing.T) *kube.Backend {
			restartingPod := corev1.Pod{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "checkout-restarting-1", Namespace: ns, UID: "uid-pod-restart-1", ResourceVersion: "801",
					CreationTimestamp: tCreated,
					Labels:            map[string]string{"app": "checkout"},
				},
				Spec: corev1.PodSpec{
					NodeName:   "worker-01",
					Containers: []corev1.Container{{Name: "checkout", Image: "registry.example.internal/checkout:2.4.0"}},
				},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue, LastTransitionTime: tCreated}},
					ContainerStatuses: []corev1.ContainerStatus{{
						Name: "checkout", Ready: true, RestartCount: 4, ContainerID: "containerd://checkout-r4",
					}},
				},
			}
			stalledDep := appsv1.Deployment{
				TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
				ObjectMeta: metav1.ObjectMeta{
					Name: "payments-api", Namespace: ns, UID: "uid-dep-stalled-1", Generation: 4, ResourceVersion: "802",
					CreationTimestamp: tCreated,
				},
				Spec: appsv1.DeploymentSpec{
					Replicas: &replicas2,
					Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "payments-api"}},
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "registry.example.internal/payments:v4.2.0"}}},
					},
				},
				Status: appsv1.DeploymentStatus{
					ObservedGeneration: 4, Replicas: 3, UpdatedReplicas: 1, ReadyReplicas: 2, AvailableReplicas: 2, UnavailableReplicas: 1,
					Conditions: []appsv1.DeploymentCondition{
						{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue, LastTransitionTime: tCreated},
						{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue, Reason: "ReplicaSetUpdated", LastTransitionTime: tWarn},
					},
				},
			}
			services := make([]corev1.Service, 21)
			for i := range services {
				name := fmt.Sprintf("svc-%02d", i+1)
				services[i] = corev1.Service{
					TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
					ObjectMeta: metav1.ObjectMeta{
						Name: name, Namespace: ns, UID: types.UID("uid-" + name), ResourceVersion: "803",
						CreationTimestamp: tCreated,
					},
					Spec: corev1.ServiceSpec{
						Type:      corev1.ServiceTypeClusterIP,
						ClusterIP: fmt.Sprintf("10.96.1.%d", i+10),
						Ports:     []corev1.ServicePort{{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromInt32(8080)}},
					},
				}
			}
			events := &corev1.EventList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "EventList"},
				ListMeta: metav1.ListMeta{ResourceVersion: "804"},
				Items: []corev1.Event{{
					ObjectMeta:     metav1.ObjectMeta{Name: "ev-ns-warn-1", Namespace: ns, UID: "uid-ev-ns-1", CreationTimestamp: tWarn},
					InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: restartingPod.Name, Namespace: ns, UID: restartingPod.UID},
					Type:           "Warning", Reason: "BackOff", Message: "Back-off restarting container checkout", Count: 4, LastTimestamp: tWarn,
				}},
			}

			mux := http.NewServeMux()
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/pods", func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, &corev1.PodList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"}, ListMeta: metav1.ListMeta{ResourceVersion: "801"}, Items: []corev1.Pod{restartingPod}})
			})
			mux.HandleFunc("/apis/apps/v1/namespaces/"+ns+"/deployments", func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, &appsv1.DeploymentList{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "DeploymentList"}, ListMeta: metav1.ListMeta{ResourceVersion: "802"}, Items: []appsv1.Deployment{stalledDep}})
			})
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/services", func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, &corev1.ServiceList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceList"}, ListMeta: metav1.ListMeta{ResourceVersion: "803"}, Items: services})
			})
			mux.HandleFunc("/api/v1/namespaces/"+ns+"/events", func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, events)
			})
			return newFixtureBackend(t, "prod-us", ns, mux)
		},
		verifyInv: func(t *testing.T, b bundle.Bundle, jsonStr, mdStr string) {
			if bundle.IsHealthyCapture(b.Investigation) {
				t.Errorf("namespace snapshot must not be reported healthy")
			}
			if out := b.Investigation.Outcome; out == nil || out.Status != core.StatusPartial || !out.Usable || len(out.Gaps) != 1 || !strings.Contains(out.Gaps[0], "Namespace Services") {
				t.Errorf("20 of 21 Services retained without a usable partial outcome: %+v", out)
			}
			for _, want := range []string{
				"**Top findings:** 1 unhealthy Pod(s) · 1 degraded Deployment(s) · Services truncated (20/21 retained)",
				"Namespace Pods sample found **1** unhealthy/restarting Pod(s).",
				"Namespace Deployments sample found **1** degraded/progressing Deployment(s).",
				"Namespace Services sample retained **20**",
				"of **21**",
				"1 omitted by cap",
			} {
				if !strings.Contains(mdStr, want) {
					t.Errorf("namespace-snapshot markdown missing %q:\n%s", want, mdStr)
				}
			}
			var foundSvc bool
			for _, obs := range b.Investigation.Observations {
				if obs.Title == "Namespace Services" {
					foundSvc = true
					retained, _ := core.JSONPointerValue(obs.Payload, "/retained_count")
					fetched, _ := core.JSONPointerValue(obs.Payload, "/fetched_count")
					omitted, _ := core.JSONPointerValue(obs.Payload, "/omitted_count")
					trunc, _ := core.JSONPointerValue(obs.Payload, "/truncated")
					if retained != float64(20) || fetched != float64(21) || omitted != float64(1) || trunc != true {
						t.Errorf("unexpected Namespace Services metadata: retained=%v fetched=%v omitted=%v truncated=%v", retained, fetched, omitted, trunc)
					}
				}
			}
			if !foundSvc {
				t.Errorf("missing Namespace Services observation")
			}
		},
	}
}

func TestGoldenBundleAndMarkdownSnapshots(t *testing.T) {
	scenarios := []goldenScenario{
		scenarioCrashLoop(),
		scenarioOOMKilled(),
		scenarioStalledRollout(),
		scenarioRBAC403Degraded(),
		scenarioNamespaceSnapshot(),
	}

	testdataDir := filepath.Join("testdata")

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			backend := sc.build(t)
			inv := backend.CollectInvestigation(context.Background(), sc.target, "", nil)
			normalizeInvestigation(inv, sc.fixedID)

			b := bundle.Build(inv, goldenKubixVersion, false)
			if b.SchemaVersion != bundle.SchemaVersion {
				t.Fatalf("schema_version = %q, want %q", b.SchemaVersion, bundle.SchemaVersion)
			}
			// Every citation must resolve deterministically and match supported source semantics.
			for _, cit := range b.Investigation.Citations {
				obs, _, ok := b.Investigation.ResolveCitation(cit.ID)
				if !ok {
					t.Fatalf("unresolved citation %s in scenario %s", cit.ID, sc.name)
				}
				if obs.Source != "kubernetes/pods" && strings.HasPrefix(cit.JSONPointer, "/details/containers/") {
					for _, runtimeSuffix := range []string{"/ready", "/restart_count", "/state", "/last_state"} {
						if strings.Contains(cit.JSONPointer, runtimeSuffix) {
							t.Fatalf("unsupported container runtime citation %s on %s pointer %s in scenario %s", cit.ID, obs.Source, cit.JSONPointer, sc.name)
						}
					}
				}
			}

			rawJSON, err := bundle.RenderJSON(b)
			if err != nil {
				t.Fatalf("RenderJSON: %v", err)
			}
			gotJSON := string(rawJSON) + "\n"
			gotMD := bundle.RenderMarkdown(b, false)

			// Every [E#] reference in summary and rendered Markdown must resolve.
			refRe := regexp.MustCompile(`\[(E\d+)\]`)
			for _, text := range []string{b.SummaryMarkdown, gotMD} {
				for _, match := range refRe.FindAllStringSubmatch(text, -1) {
					if _, _, ok := b.Investigation.ResolveCitation(match[1]); !ok {
						t.Fatalf("rendered markdown references unresolved citation [%s] in scenario %s", match[1], sc.name)
					}
				}
			}

			if !utf8.ValidString(gotJSON) || !utf8.ValidString(gotMD) {
				t.Fatalf("golden output for %s is not valid UTF-8", sc.name)
			}
			if m := localOffsetPattern.FindString(gotJSON); m != "" {
				t.Fatalf("non-UTC timezone offset %q found in %s JSON snapshot (must normalize to UTC for cross-TZ determinism)", m, sc.name)
			}
			if m := localOffsetPattern.FindString(gotMD); m != "" {
				t.Fatalf("non-UTC timezone offset %q found in %s Markdown snapshot (must normalize to UTC for cross-TZ determinism)", m, sc.name)
			}

			sc.verifyInv(t, b, gotJSON, gotMD)

			jsonPath := filepath.Join(testdataDir, sc.name+".json")
			mdPath := filepath.Join(testdataDir, sc.name+".md")

			if *updateGolden {
				if err := os.MkdirAll(testdataDir, 0755); err != nil {
					t.Fatalf("mkdir testdata: %v", err)
				}
				if err := os.WriteFile(jsonPath, []byte(gotJSON), 0644); err != nil {
					t.Fatalf("write %s: %v", jsonPath, err)
				}
				if err := os.WriteFile(mdPath, []byte(gotMD), 0644); err != nil {
					t.Fatalf("write %s: %v", mdPath, err)
				}
				return
			}

			compareGolden(t, jsonPath, gotJSON)
			compareGolden(t, mdPath, gotMD)
		})
	}
}

func compareGolden(t *testing.T, path, got string) {
	t.Helper()
	wantBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden file %s: %v (run `go test ./test/golden -update` to create/refresh)", path, err)
	}
	want := strings.ReplaceAll(string(wantBytes), "\r\n", "\n")
	gotNorm := strings.ReplaceAll(got, "\r\n", "\n")
	if gotNorm != want {
		t.Errorf("golden mismatch for %s (run `go test ./test/golden -update` if intentional):\n%s", path, firstDiffLine(want, gotNorm))
	}
}

func firstDiffLine(want, got string) string {
	wantLines := strings.Split(want, "\n")
	gotLines := strings.Split(got, "\n")
	limit := min(len(wantLines), len(gotLines))
	for i := 0; i < limit; i++ {
		if wantLines[i] != gotLines[i] {
			return "first difference at line " + strconv.Itoa(i+1) + ":\n  want: " + wantLines[i] + "\n  got:  " + gotLines[i]
		}
	}
	return "line count mismatch: want " + strconv.Itoa(len(wantLines)) + ", got " + strconv.Itoa(len(gotLines))
}
