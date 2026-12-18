package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/evan-ctrlai/kubix/internal/config"
	"github.com/evan-ctrlai/kubix/internal/core"
)

type resourceCollectorFixture struct {
	*fakeBackend
	inv *core.Investigation
}

func (f *resourceCollectorFixture) CollectInvestigation(context.Context, core.ResourceRef, string, func(string)) *core.Investigation {
	return f.inv
}

func TestR03ModelDisabledInvestigatorScopedWording(t *testing.T) {
	t.Run("ready node alone produces no pod, restart, or log claims", func(t *testing.T) {
		ref := core.ResourceRef{Kind: "nodes", Name: "worker-1", UID: "node-1"}
		inv := core.NewKindInvestigation("node", "prod", "", ref)
		inv.AddObservation(core.Observation{
			Title: "Node snapshot", Source: "kubernetes/nodes", Ref: ref, State: "captured", Format: "json",
			Payload: `{"ref":{"kind":"nodes","namespace":"","name":"worker-1","uid":"node-1"},"status":"Ready","summary":"CPU 4 | memory 16Gi","details":{"unschedulable":false,"conditions":[{"type":"Ready","status":"True"}]}}`,
		})
		fb := backendFixture()
		a := New(&resourceCollectorFixture{fakeBackend: fb, inv: inv}, config.DefaultModelSettings(), false)
		ans := a.Investigate(context.Background(), ref, "", nil)
		lower := strings.ToLower(ans.Text)
		for _, forbidden := range []string{"captured pod", "restarts", "failure logs", "warning events"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("model-disabled node investigation made unsupported %q claim:\n%s", forbidden, ans.Text)
			}
		}
		if !strings.Contains(ans.Text, "worker-1") || !strings.Contains(ans.Text, "[E") {
			t.Fatalf("node investigation missing cited claim:\n%s", ans.Text)
		}
	})

	t.Run("completed job produces job-specific wording", func(t *testing.T) {
		ref := core.ResourceRef{Kind: "jobs", Namespace: "demo", Name: "migrate", UID: "job-1"}
		inv := core.NewKindInvestigation("job", "prod", "demo", ref)
		inv.AddObservation(core.Observation{
			Title: "Job snapshot", Source: "kubernetes/jobs", Ref: ref, State: "captured", Format: "json",
			Payload: `{"ref":{"kind":"jobs","namespace":"demo","name":"migrate","uid":"job-1"},"status":"Complete","summary":"Succeeded 1/1 | active 0 | failed 0","details":{"completions":1,"active":0,"succeeded":1,"failed":0,"conditions":[{"type":"Complete","status":"True"}]}}`,
		})
		a := New(&resourceCollectorFixture{fakeBackend: backendFixture(), inv: inv}, config.DefaultModelSettings(), false)
		ans := a.Investigate(context.Background(), ref, "", nil)
		lower := strings.ToLower(ans.Text)
		if strings.Contains(lower, "captured pod") || strings.Contains(lower, "zero restarts") {
			t.Fatalf("completed job used pod wording:\n%s", ans.Text)
		}
		if !strings.Contains(ans.Text, "Complete") || !strings.Contains(ans.Text, "migrate") {
			t.Fatalf("completed job missing job wording:\n%s", ans.Text)
		}
	})

	t.Run("available deployment with restarting ready child does not deny restarts", func(t *testing.T) {
		ref := core.ResourceRef{Kind: "deployments", Namespace: "demo", Name: "web", UID: "dep-1"}
		inv := core.NewKindInvestigation("deployment", "prod", "demo", ref)
		inv.AddObservation(core.Observation{
			Title: "Deployment snapshot", Source: "kubernetes/deployments", Ref: ref, State: "captured", Format: "json",
			Payload: `{"ref":{"kind":"deployments","namespace":"demo","name":"web","uid":"dep-1"},"status":"Available","summary":"Ready 1/1 | updated 1","details":{"desired_replicas":1,"ready_replicas":1}}`,
		})
		childPod, _ := json.Marshal(map[string]any{
			"unhealthy_count": 1,
			"owned_count":     1,
			"pods": []core.Resource{{
				Ref:     core.ResourceRef{Kind: "pods", Namespace: "demo", Name: "web-abc", UID: "pod-c1"},
				Status:  "Running",
				Summary: "Ready 1/1 | restarts 3 | node n1",
				Details: map[string]any{
					"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
					"containers": []any{map[string]any{"name": "web", "kind": "regular", "ready": true, "restart_count": 3}},
				},
			}},
		})
		inv.AddObservation(core.Observation{
			Title: "Deployment child Pods", Source: "kubernetes/pods", Ref: ref, State: "sampled", Format: "json",
			Payload: string(childPod),
		})
		a := New(&resourceCollectorFixture{fakeBackend: backendFixture(), inv: inv}, config.DefaultModelSettings(), false)
		ans := a.Investigate(context.Background(), ref, "", nil)
		lower := strings.ToLower(ans.Text)
		if strings.Contains(lower, "zero restarts") || strings.Contains(lower, "no active failure, restarts") {
			t.Fatalf("deployment with restarting child denied restarts:\n%s", ans.Text)
		}
		if !strings.Contains(ans.Text, "Available") || !strings.Contains(ans.Text, "restarts 3") {
			t.Fatalf("deployment investigation dropped Available or child restart facts:\n%s", ans.Text)
		}
	})
}
