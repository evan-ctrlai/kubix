package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/demo"
	"github.com/evan-ctrlai/kubix/internal/kube"
)

func TestMCPNamespaceRetainedEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		wantError     bool
	}{
		{"omitted", `{"omitted":true,"reason":"Structured evidence exceeded the capture limit"}`, true},
		{"empty", `{"events":[],"matched_count":0,"truncated":false}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := core.ResourceRef{Kind: "namespace", Namespace: "demo", Name: "demo"}
			inv := core.NewKindInvestigation("namespace", "demo-cluster", "demo", ref)
			for _, kind := range []string{"pods", "deployments", "services"} {
				inv.AddObservation(core.Observation{Title: kind, Source: "kubernetes/" + kind, State: "unavailable", Errors: []string{"403 forbidden"}})
			}
			inv.AddObservation(core.Observation{Title: "Namespace Warning events", Source: "kubernetes/events", State: "sampled", Format: "json", Payload: tc.payload})
			backend := &hugeMarkdownCollectorBackend{Backend: demo.New(), inv: inv}
			srv := NewServer(backend, "test", true, 5*time.Second)
			res := srv.callToolGuarded(context.Background(), "kubix_collect_bundle", json.RawMessage(`{"kind":"namespace"}`))
			cached := srv.lookupInvestigation(inv.ID)
			if res["isError"] != tc.wantError || (cached == nil) != tc.wantError {
				t.Fatalf("isError=%v cached=%t", res["isError"], cached != nil)
			}
			if cached != nil && (cached.Outcome == nil || cached.Outcome.Status != core.StatusPartial) {
				t.Fatalf("expected usable partial capture, got %+v", cached.Outcome)
			}
		})
	}
}

func TestEventCitationPageCoverage(t *testing.T) {
	for _, more := range []bool{true, false} {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "apps", UID: "pod"}}
		api := fake.NewClientset(pod)
		events := &corev1.EventList{}
		if more {
			events.Continue = "opaque"
			events.Items = []corev1.Event{{
				ObjectMeta:     metav1.ObjectMeta{Name: "scheduled", Namespace: "apps", UID: "event"},
				InvolvedObject: corev1.ObjectReference{UID: pod.UID}, Type: "Normal", Reason: "Scheduled", Message: "assigned",
			}}
		}
		api.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) { return true, events, nil })
		srv := NewServer(kube.NewWithClient(api, "lab", "apps"), "test", false, 10*time.Second)
		_, envelope := decodeToolTextJSON(t, srv.callToolGuarded(t.Context(), "kubix_collect_bundle", json.RawMessage(`{"kind":"pod","name":"app","format":"json"}`)))
		id, _ := envelope["investigation_id"].(string)
		inv := srv.lookupInvestigation(id)
		if inv == nil {
			t.Fatalf("bundle unavailable: %v", envelope)
		}
		before, _ := json.Marshal(inv)
		reads := len(api.Actions())
		want := map[string]any{"/warning_count": float64(0)}
		if more {
			want["/events/0/summary"] = "Scheduled: assigned"
		}
		for _, c := range inv.Citations {
			expected, match := want[c.JSONPointer]
			if !match {
				continue
			}
			o, _, ok := inv.ResolveCitation(c.ID)
			if !ok || o.Title != "Pod events" {
				continue
			}
			args, _ := json.Marshal(map[string]string{"investigation_id": id, "citation_id": c.ID})
			text, result := decodeToolTextJSON(t, srv.callToolGuarded(t.Context(), "kubix_read_citation", args))
			const warning = "additional API results were not inspected"
			_, gap := o.RetainedEvidence()
			if result["excerpt"] != expected || strings.Contains(gap, warning) != more ||
				strings.Count(strings.ToLower(text), strings.ToLower(warning)) != strings.Count(gap, warning) {
				t.Errorf("%s more=%t: expected %v with gap %q, got %v and %v", c.JSONPointer, more, expected, gap, result["excerpt"], result["observation"])
			}
			delete(want, c.JSONPointer)
		}
		after, _ := json.Marshal(srv.lookupInvestigation(id))
		if len(want) != 0 || reads != len(api.Actions()) || string(before) != string(after) {
			t.Fatalf("unresolved=%v, extra reads=%d, cache changed=%t", want, len(api.Actions())-reads, string(before) != string(after))
		}
	}
}

func TestR11MCPCollectTypedOutcomes(t *testing.T) {
	t.Run("missing demo deployment returns isError true", func(t *testing.T) {
		srv := NewServer(demo.New(), "0.3.0-test", true, 10*time.Second)
		rawArgs, _ := json.Marshal(map[string]any{"kind": "deployment", "name": "does-not-exist"})
		res := srv.callToolGuarded(context.Background(), "kubix_collect_bundle", rawArgs)
		if res["isError"] != true {
			t.Fatalf("missing demo deployment expected isError=true, got %+v", res)
		}
	})

	t.Run("cancelled context returns isError true", func(t *testing.T) {
		srv := NewServer(demo.New(), "0.3.0-test", true, 10*time.Second)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		rawArgs, _ := json.Marshal(map[string]any{"kind": "pod", "name": "checkout-7d9b6-x2k9p"})
		res := srv.callToolGuarded(ctx, "kubix_collect_bundle", rawArgs)
		if res["isError"] != true {
			t.Fatalf("cancelled collect expected isError=true, got %+v", res)
		}
	})

	t.Run("successful empty namespace list returns isError false", func(t *testing.T) {
		api := fake.NewClientset()
		srv := NewServer(kube.NewWithClient(api, "test", "empty-ns"), "0.3.0-test", false, 10*time.Second)
		rawArgs, _ := json.Marshal(map[string]any{"kind": "namespace", "namespace": "empty-ns"})
		res := srv.callToolGuarded(context.Background(), "kubix_collect_bundle", rawArgs)
		if res["isError"] != false {
			t.Fatalf("successful empty namespace list expected isError=false, got %+v", res)
		}
	})

	t.Run("partial RBAC access returns isError false with explicit gaps", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "billing-1", Namespace: "apps", UID: "pod-1"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:1"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: false, RestartCount: 2}}},
		}
		api := fake.NewClientset(pod)
		api.PrependReactor("list", "events", func(action ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "events"}, "", errors.New("denied"))
		})
		srv := NewServer(kube.NewWithClient(api, "test", "apps"), "0.3.0-test", false, 10*time.Second)
		rawArgs, _ := json.Marshal(map[string]any{"kind": "pod", "namespace": "apps", "name": "billing-1"})
		res := srv.callToolGuarded(context.Background(), "kubix_collect_bundle", rawArgs)
		if res["isError"] != false {
			t.Fatalf("partial RBAC collect expected isError=false, got %+v", res)
		}
		content := res["content"].([]map[string]any)[0]["text"].(string)
		if !strings.Contains(content, "403") || !strings.Contains(content, "partial") {
			t.Fatalf("partial RBAC collect must surface explicit gaps and partial outcome:\n%s", content)
		}
	})

	t.Run("R10 MCP bundle rendering leaves projection redaction totals unchanged", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: "tok-mcp", Namespace: "apps", UID: "pod-tok",
				Labels: map[string]string{"token": "demo"},
			},
			Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:1"}}},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: true, RestartCount: 0}}},
		}
		srv := NewServer(kube.NewWithClient(fake.NewClientset(pod), "test", "apps"), "0.3.0-test", false, 10*time.Second)
		rawArgs, _ := json.Marshal(map[string]any{"kind": "pod", "namespace": "apps", "name": "tok-mcp", "format": "json"})
		res1 := srv.callToolGuarded(context.Background(), "kubix_collect_bundle", rawArgs)
		res2 := srv.callToolGuarded(context.Background(), "kubix_collect_bundle", rawArgs)
		for idx, res := range []map[string]any{res1, res2} {
			if res["isError"] != false {
				t.Fatalf("call %d failed: %+v", idx+1, res)
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(res["content"].([]map[string]any)[0]["text"].(string)), &decoded); err != nil {
				t.Fatal(err)
			}
			rs := decoded["redaction_summary"].(map[string]any)
			if rs["sensitive_keys_redacted"] != float64(1) || rs["secrets_redacted"] != float64(0) || rs["controls_stripped"] != float64(0) || rs["truncations"] != float64(0) {
				t.Fatalf("call %d unexpected MCP redaction_summary: %+v", idx+1, rs)
			}
		}
	})
}
