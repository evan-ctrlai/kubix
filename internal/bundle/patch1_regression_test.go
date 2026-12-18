package bundle

import (
	"strings"
	"testing"

	"github.com/evan-ctrlai/kubix/internal/core"
)

func TestR03ScopedHealthClaimsAndKindWording(t *testing.T) {
	t.Run("ready node alone produces no pod, restart, or log claims and cites positive claim", func(t *testing.T) {
		ref := core.ResourceRef{Kind: "nodes", Name: "worker-01", UID: "node-1"}
		inv := core.NewKindInvestigation("node", "prod", "", ref)
		inv.AddObservation(core.Observation{
			Title: "Node snapshot", Source: "kubernetes/nodes", Ref: ref, State: "captured", Format: "json",
			Payload: `{"ref":{"kind":"nodes","namespace":"","name":"worker-01","uid":"node-1"},"status":"Ready","summary":"CPU 4 | memory 16Gi","details":{"unschedulable":false,"conditions":[{"type":"Ready","status":"True","reason":"KubeletReady"}]}}`,
		})
		b := Build(inv, "0.3.0-test", false)
		if !IsHealthyCapture(b.Investigation) {
			t.Fatal("Ready Node alone should be recognized as healthy")
		}
		md := RenderMarkdown(b, false)
		lower := strings.ToLower(md)
		for _, forbidden := range []string{"restarts", "pod", "failure logs", "warning events"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("Ready Node alone made unsupported %q claim:\n%s", forbidden, md)
			}
		}
		if !strings.Contains(md, "Node `worker-01`") || !strings.Contains(md, "[E") {
			t.Fatalf("Ready Node missing cited positive claim:\n%s", md)
		}
	})

	t.Run("completed job receives appropriate kind-specific wording", func(t *testing.T) {
		ref := core.ResourceRef{Kind: "jobs", Namespace: "batch", Name: "nightly", UID: "job-1"}
		inv := core.NewKindInvestigation("job", "prod", "batch", ref)
		inv.AddObservation(core.Observation{
			Title: "Job snapshot", Source: "kubernetes/jobs", Ref: ref, State: "captured", Format: "json",
			Payload: `{"ref":{"kind":"jobs","namespace":"batch","name":"nightly","uid":"job-1"},"status":"Complete","summary":"Succeeded 1/1 | active 0 | failed 0","details":{"completions":1,"active":0,"succeeded":1,"failed":0,"conditions":[{"type":"Complete","status":"True"}]}}`,
		})
		b := Build(inv, "0.3.0-test", false)
		if !IsHealthyCapture(b.Investigation) {
			t.Fatal("completed Job with 0 failures should be recognized as healthy")
		}
		md := RenderMarkdown(b, false)
		lower := strings.ToLower(md)
		if strings.Contains(lower, "captured pod") || strings.Contains(lower, "restarts") || strings.Contains(lower, "failure logs") {
			t.Fatalf("completed Job received Pod/restart/log wording:\n%s", md)
		}
		if !strings.Contains(md, "**Complete**") || !strings.Contains(md, "Job `nightly`") {
			t.Fatalf("completed Job missing appropriate wording:\n%s", md)
		}
	})

	t.Run("running pod with ready containers and PodReady false, unknown, or missing never earns unconditional Ready claim", func(t *testing.T) {
		cases := []struct {
			name       string
			conditions string
			gates      string
			wantHealth bool
		}{
			{"PodReady false", `[{"type":"Ready","status":"False","reason":"ReadinessGatesNotReady","message":"gate pending"}]`, `["example.com/lb-ready"]`, false},
			{"PodReady unknown", `[{"type":"Ready","status":"Unknown","reason":"NodeLost"}]`, `[]`, false},
			{"PodReady missing", `[{"type":"PodScheduled","status":"True"}]`, `[]`, false},
			{"satisfied readiness gate control", `[{"type":"Ready","status":"True"},{"type":"example.com/lb-ready","status":"True"}]`, `["example.com/lb-ready"]`, true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ref := core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "web-1", UID: "pod-1"}
				inv := core.NewKindInvestigation("pod", "prod", "apps", ref)
				inv.AddObservation(core.Observation{
					Title: "Pod snapshot", Source: "kubernetes/pods", Ref: ref, State: "captured", Format: "json",
					Payload: `{"ref":{"kind":"pods","namespace":"apps","name":"web-1","uid":"pod-1"},"status":"Running","summary":"Ready 1/1 | restarts 0 | node n1","details":{"readiness_gates":` + tc.gates + `,"conditions":` + tc.conditions + `,"containers":[{"name":"web","kind":"regular","ready":true,"restart_count":0}]}}`,
				})
				b := Build(inv, "0.3.0-test", false)
				if got := IsHealthyCapture(b.Investigation); got != tc.wantHealth {
					t.Fatalf("IsHealthyCapture=%v want %v\nsummary:\n%s", got, tc.wantHealth, b.SummaryMarkdown)
				}
				if !tc.wantHealth && strings.Contains(b.SummaryMarkdown, "No active failure") {
					t.Fatalf("unready/unknown pod earned healthy claim:\n%s", b.SummaryMarkdown)
				}
				if tc.wantHealth && !strings.Contains(b.SummaryMarkdown, "Ready=True") {
					t.Fatalf("healthy control missing cited Ready=True:\n%s", b.SummaryMarkdown)
				}
			})
		}
	})
}
