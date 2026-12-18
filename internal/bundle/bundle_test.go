package bundle

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/evan-ctrlai/kubix/internal/core"
)

func TestBuildAndRenderMarkdownAndJSON(t *testing.T) {
	inv := core.NewKindInvestigation("service", "prod-us", "payments", core.ResourceRef{Kind: "services", Namespace: "payments", Name: "checkout-svc", UID: "svc-1"})
	inv.Redactions = core.RedactionStats{SecretsRedacted: 2, SensitiveKeysRedacted: 1, ControlsStripped: 3, Truncations: 1}
	inv.AddObservation(core.Observation{
		Title: "Service snapshot", Source: "kubernetes/services", Ref: inv.Target, State: "captured", Format: "json",
		Payload: `{"ref":{"kind":"services","namespace":"payments","name":"checkout-svc","uid":"svc-1"},"status":"ClusterIP","summary":"10.96.0.20 | 80/TCP","details":{"ports":[{"port":80,"target_port":"9090"}]}}`,
	})
	inv.AddObservation(core.Observation{
		Title: "Service routing analysis", Source: "kubix/routing-analysis", Ref: inv.Target, State: "captured", Format: "json",
		Payload: `{"healthy":false,"matched_pods":1,"ready_pods":1,"total_endpoints":1,"ready_endpoints":1,"findings":["Service port 80 targets 9090, which is not declared on any matching Pod container"]}`,
	})

	b := Build(inv, "0.3.0-dev", false)
	if b.SchemaVersion != SchemaVersion {
		t.Fatalf("schema version = %q", b.SchemaVersion)
	}
	if b.RedactionSummary.Total() != 7 {
		t.Fatalf("redaction total = %d, want 7", b.RedactionSummary.Total())
	}

	md := RenderMarkdown(b, false)
	for _, want := range []string{
		"Kubix Incident Bundle",
		"Service routing investigation",
		"targets 9090",
		"2 secret(s) scrubbed",
		"Best-effort redaction",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}

	raw, err := RenderJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if decoded["schema_version"] != SchemaVersion {
		t.Fatalf("unexpected decoded schema_version: %v", decoded["schema_version"])
	}
}

func TestAddFocusedCitationsIdempotent(t *testing.T) {
	inv := core.NewKindInvestigation("pod", "test", "demo", core.ResourceRef{Kind: "pods", Namespace: "demo", Name: "app", UID: "u1"})
	inv.AddObservation(core.Observation{
		Title: "Pod", Source: "kubernetes/pods", Ref: inv.Target, State: "captured", Format: "json",
		Payload: `{"status":"CrashLoopBackOff","summary":"0/1"}`,
	})
	AddFocusedCitations(inv)
	count1 := len(inv.Citations)
	AddFocusedCitations(inv)
	if len(inv.Citations) != count1 {
		t.Fatalf("AddFocusedCitations not idempotent: %d -> %d", count1, len(inv.Citations))
	}
}

func BenchmarkBundleBuildAndRenderMarkdown(b *testing.B) {
	inv := core.NewKindInvestigation("pod", "prod-us", "payments", core.ResourceRef{Kind: "pods", Namespace: "payments", Name: "checkout-7d9b6-x2k9p", UID: "pod-1"})
	inv.AddObservation(core.Observation{
		Title: "Pod snapshot", Source: "kubernetes/pods", Ref: inv.Target, State: "captured", Format: "json",
		Payload: `{"ref":{"kind":"pods","namespace":"payments","name":"checkout-7d9b6-x2k9p","uid":"pod-1"},"status":"CrashLoopBackOff","summary":"0/1 ready · 12 restarts","details":{"conditions":[{"type":"Initialized","status":"True","reason":"","message":""},{"type":"Ready","status":"False","reason":"ContainersNotReady","message":"containers with unready status: [checkout]"}],"containers":[{"name":"checkout","kind":"regular","ready":false,"restart_count":12,"state":{"waiting":{"reason":"CrashLoopBackOff","message":"back-off 5m0s restarting failed container"}},"last_state":{"terminated":{"reason":"OOMKilled","exit_code":137}},"resources":{"limits":{"memory":"256Mi"}}}]}}`,
	})
	inv.AddObservation(core.Observation{
		Title: "ReplicaSet owner", Source: "kubernetes/replicasets", Ref: core.ResourceRef{Kind: "replicasets", Namespace: "payments", Name: "checkout-7d9b6", UID: "rs-1"}, State: "captured", Format: "json",
		Payload: `{"ref":{"kind":"replicasets","namespace":"payments","name":"checkout-7d9b6","uid":"rs-1"},"status":"Progressing","summary":"0/1 ready · revision 7","details":{"ready_replicas":0,"desired_replicas":1}}`,
	})
	inv.AddObservation(core.Observation{
		Title: "Deployment owner", Source: "kubernetes/deployments", Ref: core.ResourceRef{Kind: "deployments", Namespace: "payments", Name: "checkout", UID: "dep-1"}, State: "captured", Format: "json",
		Payload: `{"ref":{"kind":"deployments","namespace":"payments","name":"checkout","uid":"dep-1"},"status":"Progressing","summary":"0/1 available · revision 7","details":{"ready_replicas":0,"desired_replicas":1}}`,
	})
	inv.AddObservation(core.Observation{
		Title: "Previous logs · checkout", Source: "kubernetes/pods/log", Ref: inv.Target, State: "sampled", Format: "log",
		Query:   "GET pod/log previous=true",
		Payload: "2026-11-13T15:30:00Z INFO starting checkout service\n2026-11-13T15:30:01Z FATAL: required setting DATABASE_URL is missing\n2026-11-13T15:30:01Z application exiting with code 1\n",
	})
	inv.AddObservation(core.Observation{
		Title: "Pod events", Source: "kubernetes/events", Ref: inv.Target, State: "sampled", Format: "json",
		Payload: `{"events":[{"ref":{"kind":"events","namespace":"payments","name":"ev-1"},"status":"Warning","summary":"BackOff: restarting failed container checkout"}],"matched_count":1,"truncated":false}`,
	})

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		bnd := Build(inv, "0.3.0-dev", false)
		_ = RenderMarkdown(bnd, false)
	}
}
