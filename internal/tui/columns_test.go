package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/kube"
)

func TestPodColumnsUseAllReportedStatuses(t *testing.T) {
	m, _, _ := testModel(t)
	m.resize(140, 44)
	for _, tc := range []struct {
		regular, init   int
		last            string
		ready, restarts string
	}{
		{21, 0, "restart", "20/21", "3"},
		{21, 0, "missing", "20/20*", "0+"},
		{21, 0, "ready", "21/21", "0"},
		{20, 11, "restart", "20/20", "3"},
		{20, 11, "missing", "20/20", "0+"},
		{20, 11, "ready", "20/20", "0"},
	} {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "demo", UID: "pod-1"}}
		for i := range tc.regular + tc.init {
			name := fmt.Sprintf("app-%d", i)
			specs, statuses := &pod.Spec.Containers, &pod.Status.ContainerStatuses
			if i >= tc.regular {
				specs, statuses = &pod.Spec.InitContainers, &pod.Status.InitContainerStatuses
			}
			*specs = append(*specs, corev1.Container{Name: name})
			state := corev1.ContainerStatus{Name: name, Ready: true}
			if i == tc.regular+tc.init-1 {
				switch tc.last {
				case "missing":
					continue
				case "restart":
					state.Ready, state.RestartCount = false, 3
				}
			}
			*statuses = append(*statuses, state)
		}
		b := kube.NewWithClient(fake.NewClientset(pod), "test", "demo")
		result := b.ListResources(context.Background(), "pods", "demo", "", 1)
		if len(result.Resources) != 1 {
			t.Fatal(result.Errors)
		}
		m.setResources(result.Resources)
		table := strings.Join(strings.Fields(ansi.Strip(m.resourceTable())), " ")
		if !strings.Contains(table, "app "+tc.ready+" "+tc.restarts+" ") {
			t.Errorf("expected %+v, got %s", tc, table)
		}
	}
}

func TestOperatorColumnFormatting(t *testing.T) {
	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)

	pod := core.Resource{
		Ref:    core.ResourceRef{Kind: "pods", Namespace: "kubix-test-alpha", Name: "payments-multi-abc"},
		Status: "CrashLoopBackOff",
		Details: map[string]any{
			"created_at": now.Add(-12 * time.Minute).Format(time.RFC3339),
			"containers": []any{
				map[string]any{"name": "init", "kind": "init", "ready": true, "restart_count": 0},
				map[string]any{"name": "api", "kind": "regular", "ready": true, "restart_count": 1},
				map[string]any{"name": "sidecar", "kind": "regular", "ready": false, "restart_count": 4},
			},
		},
	}
	if got := formatReady(pod); got != "1/2" {
		t.Fatalf("pod ready=%q want 1/2", got)
	}
	if got := formatRestarts(pod); got != "5" {
		t.Fatalf("pod restarts=%q want 5", got)
	}
	if got := formatResourceAge(pod, now); got != "12m" {
		t.Fatalf("pod age=%q want 12m", got)
	}

	deploy := core.Resource{
		Ref:    core.ResourceRef{Kind: "deployments", Namespace: "demo", Name: "checkout"},
		Status: "Unavailable",
		Details: map[string]any{
			"created_at":       now.Add(-3 * time.Hour).Format(time.RFC3339),
			"ready_replicas":   float64(0),
			"desired_replicas": float64(2),
		},
	}
	if got := formatReady(deploy); got != "0/2" {
		t.Fatalf("deploy ready=%q want 0/2", got)
	}
	if got := formatRestarts(deploy); got != "—" {
		t.Fatalf("deploy restarts=%q want —", got)
	}
	if got := formatResourceAge(deploy, now); got != "3h" {
		t.Fatalf("deploy age=%q want 3h", got)
	}

	svc := core.Resource{
		Ref:    core.ResourceRef{Kind: "services", Namespace: "demo", Name: "orders-svc"},
		Status: "ClusterIP",
		Details: map[string]any{
			"created_at": now.Add(-5 * 24 * time.Hour).Format(time.RFC3339),
		},
	}
	if got := formatReady(svc); got != "—" {
		t.Fatalf("svc ready=%q want —", got)
	}
	if got := formatResourceAge(svc, now); got != "5d" {
		t.Fatalf("svc age=%q want 5d", got)
	}

	sts := core.Resource{
		Ref:     core.ResourceRef{Kind: "statefulsets", Namespace: "demo", Name: "postgres"},
		Details: map[string]any{"ready_replicas": 2, "desired_replicas": 3},
	}
	if got := formatReady(sts); got != "2/3" {
		t.Fatalf("sts ready=%q want 2/3", got)
	}
	ds := core.Resource{
		Ref:     core.ResourceRef{Kind: "daemonsets", Namespace: "demo", Name: "node-agent"},
		Details: map[string]any{"ready_replicas": 3, "desired_replicas": 3},
	}
	if got := formatReady(ds); got != "3/3" {
		t.Fatalf("ds ready=%q want 3/3", got)
	}
	job := core.Resource{
		Ref:     core.ResourceRef{Kind: "jobs", Namespace: "demo", Name: "migrate"},
		Details: map[string]any{"succeeded": 1, "completions": 2},
	}
	if got := formatReady(job); got != "1/2" {
		t.Fatalf("job ready=%q want 1/2", got)
	}

	// Partial and missing container statuses must be omitted or explicitly labeled.
	pendingPod := core.Resource{
		Ref: core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "pending"},
		Details: map[string]any{
			"containers": []any{
				map[string]any{"name": "app", "kind": "regular", "image": "app:1"},
			},
		},
	}
	if got := formatReady(pendingPod); got != "—" {
		t.Fatalf("pending pod ready=%q want —", got)
	}
	if got := formatRestarts(pendingPod); got != "—" {
		t.Fatalf("pending pod restarts=%q want —", got)
	}
	partialPod := core.Resource{
		Ref: core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "partial"},
		Details: map[string]any{
			"containers": []any{
				map[string]any{"name": "app", "kind": "regular", "ready": true, "restart_count": 2},
				map[string]any{"name": "sidecar", "kind": "regular", "image": "sidecar:1"},
			},
		},
	}
	if got := formatReady(partialPod); got != "1/1*" {
		t.Fatalf("partial pod ready=%q want 1/1*", got)
	}
	if got := formatRestarts(partialPod); got != "2+" {
		t.Fatalf("partial pod restarts=%q want 2+", got)
	}

	// Verify responsive column widths never exceed the available table width.
	for _, width := range []int{40, 63, 81, 82, 90, 104, 138, 180} {
		specs := resourceColumns(width)
		sum := 0
		for _, s := range specs {
			sum += s.width + 2
		}
		if sum > width {
			t.Fatalf("columns overflow tableWidth=%d: sum=%d specs=%+v", width, sum, specs)
		}
	}
}
