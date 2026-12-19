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

	t.Run("completed job with real PodSucceeded Ready=false child receives healthy job wording", func(t *testing.T) {
		ref := core.ResourceRef{Kind: "jobs", Namespace: "demo", Name: "migrate-real", UID: "job-real-1"}
		inv := core.NewKindInvestigation("job", "prod", "demo", ref)
		inv.AddObservation(core.Observation{
			Title: "Job snapshot", Source: "kubernetes/jobs", Ref: ref, State: "captured", Format: "json",
			Payload: `{"ref":{"kind":"jobs","namespace":"demo","name":"migrate-real","uid":"job-real-1"},"status":"Complete","summary":"Succeeded 1/1 | active 0 | failed 0","details":{"completions":1,"active":0,"succeeded":1,"failed":0,"conditions":[{"type":"Complete","status":"True"}]}}`,
		})
		jobPods, _ := json.Marshal(map[string]any{
			"unhealthy_count": 0,
			"owned_count":     1,
			"pods": []core.Resource{{
				Ref:     core.ResourceRef{Kind: "pods", Namespace: "demo", Name: "migrate-real-xyz", UID: "pod-j1"},
				Status:  "Succeeded",
				Summary: "Ready 0/1 | restarts 0 | node n1",
				Details: map[string]any{
					"containers": []any{map[string]any{
						"name": "migrate", "kind": "regular", "ready": false, "restart_count": 0,
						"state": map[string]any{"terminated": map[string]any{"reason": "Completed", "exit_code": 0}},
					}},
				},
			}},
		})
		inv.AddObservation(core.Observation{
			Title: "Job Pods", Source: "kubernetes/pods", Ref: ref, State: "sampled", Format: "json",
			Payload: string(jobPods),
		})
		a := New(&resourceCollectorFixture{fakeBackend: backendFixture(), inv: inv}, config.DefaultModelSettings(), false)
		ans := a.Investigate(context.Background(), ref, "", nil)
		if !strings.Contains(ans.Text, "was observed **Complete** with 0 failed attempts at capture time") || !strings.Contains(ans.Text, "Showing captured observations without speculative explanations") {
			t.Fatalf("completed job with PodSucceeded child lost healthy job wording:\n%s", ans.Text)
		}
	})
}

func TestReviewConservativeCaptureGuardAllowsDiagnosisOnActiveRunningPodFailures(t *testing.T) {
	basePodObs := func(ref core.ResourceRef, readyCond string) core.Observation {
		return core.Observation{
			Title: "Pod snapshot", Source: "kubernetes/pods", Ref: ref, State: "captured", Format: "json",
			Payload: `{"ref":{"kind":"pods","namespace":"demo","name":"web-1","uid":"pod-1"},"status":"Running","summary":"Ready 1/1 | restarts 0 | node n1","details":{"conditions":[{"type":"Ready","status":"` + readyCond + `"}],"containers":[{"name":"web","kind":"regular","ready":true,"restart_count":0}]}}`,
		}
	}
	prevUnavailable := func(ref core.ResourceRef) core.Observation {
		return core.Observation{
			Title: "Previous logs · web", Source: "kubernetes/pods/log", Ref: ref,
			Query: "GET pod/log namespace=demo name=web-1 uid=pod-1 container=web previous=true",
			State: "unavailable", Format: "log", Errors: []string{"previous terminated container not found"},
		}
	}

	cases := []struct {
		name         string
		readyCond    string
		extraObs     []core.Observation
		wantSuppress bool
	}{
		{
			name:         "Running Pod with Ready=False readiness gate and unavailable previous logs must NOT suppress diagnosis",
			readyCond:    "False",
			wantSuppress: false,
		},
		{
			name:         "Running Pod with Ready=Unknown and unavailable previous logs must NOT suppress diagnosis",
			readyCond:    "Unknown",
			wantSuppress: false,
		},
		{
			name:      "Running Pod with active ERROR in current logs and unavailable previous logs must NOT suppress diagnosis",
			readyCond: "True",
			extraObs: []core.Observation{{
				Title: "Current logs · web", Source: "kubernetes/pods/log",
				Ref:   core.ResourceRef{Kind: "pods", Namespace: "demo", Name: "web-1", UID: "pod-1"},
				Query: "GET pod/log namespace=demo name=web-1 uid=pod-1 container=web previous=false",
				State: "sampled", Format: "log", Payload: "FATAL: failed to connect to database",
			}},
			wantSuppress: false,
		},
		{
			name:      "Running Pod with Warning event and unavailable previous logs must NOT suppress diagnosis",
			readyCond: "True",
			extraObs: []core.Observation{{
				Title: "Pod events", Source: "kubernetes/events",
				Ref:     core.ResourceRef{Kind: "pods", Namespace: "demo", Name: "web-1", UID: "pod-1"},
				State:   "sampled",
				Format:  "json",
				Payload: `{"events":[{"status":"Warning","summary":"Unhealthy: readiness probe failed"}]}`,
			}},
			wantSuppress: false,
		},
		{
			name:      "Running Pod with unavailable final identity verification must NOT suppress diagnosis",
			readyCond: "True",
			extraObs: []core.Observation{{
				Title: "Pod identity verification", Source: "kubernetes/pods",
				Ref:    core.ResourceRef{Kind: "pods", Namespace: "demo", Name: "web-1", UID: "pod-1"},
				State:  "unavailable",
				Format: "json",
				Errors: []string{"timeout"},
			}},
			wantSuppress: false,
		},
		{
			name:      "clean 0-restart Running Pod with Ready=True and unavailable previous logs still triggers conservative guard",
			readyCond: "True",
			extraObs: []core.Observation{{
				Title: "Pod identity verification", Source: "kubernetes/pods",
				Ref:     core.ResourceRef{Kind: "pods", Namespace: "demo", Name: "web-1", UID: "pod-1"},
				State:   "captured",
				Format:  "json",
				Payload: `{"expected_uid":"pod-1","observed_uid":"pod-1"}`,
			}},
			wantSuppress: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref := core.ResourceRef{Kind: "pods", Namespace: "demo", Name: "web-1", UID: "pod-1"}
			inv := core.NewKindInvestigation("pod", "prod", "demo", ref)
			inv.AddObservation(basePodObs(ref, tc.readyCond))
			inv.AddObservation(prevUnavailable(ref))
			for _, extra := range tc.extraObs {
				inv.AddObservation(extra)
			}
			got := conservativeCaptureReason(inv)
			if tc.wantSuppress && !strings.Contains(got, "previous logs are unavailable") {
				t.Fatalf("expected conservative previous-log guard, got %q", got)
			}
			if !tc.wantSuppress && got != "" {
				t.Fatalf("active failure was falsely suppressed by conservativeCaptureReason: %q", got)
			}
		})
	}
}
