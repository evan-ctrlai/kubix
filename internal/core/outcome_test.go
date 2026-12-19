package core

import "testing"

func TestR11EvaluateInvestigationOutcomeUsabilityRules(t *testing.T) {
	t.Run("failure record alone is not usable", func(t *testing.T) {
		inv := NewKindInvestigation("pod", "ctx", "ns", ResourceRef{Kind: "pods", Namespace: "ns", Name: "p"})
		inv.AddObservation(Observation{Title: "Pod snapshot", Source: "kubernetes/pods", State: "unavailable", Format: "json", Errors: []string{"not found"}})
		out := EvaluateInvestigationOutcome(inv)
		if out.Usable || out.Status != StatusFailed {
			t.Fatalf("failure record alone must not be usable: %+v", out)
		}
	})

	t.Run("derived summary alone is not usable", func(t *testing.T) {
		inv := NewKindInvestigation("service", "ctx", "ns", ResourceRef{Kind: "services", Namespace: "ns", Name: "s"})
		inv.AddObservation(Observation{Title: "Service routing analysis", Source: "kubix/routing-analysis", State: "captured", Format: "json", Payload: `{"healthy":false}`})
		out := EvaluateInvestigationOutcome(inv)
		if out.Usable || out.Status != StatusFailed {
			t.Fatalf("derived summary alone must not be usable: %+v", out)
		}
	})

	t.Run("successful empty list is usable", func(t *testing.T) {
		inv := NewKindInvestigation("namespace", "ctx", "empty", ResourceRef{Kind: "namespace", Namespace: "empty", Name: "empty"})
		inv.AddObservation(Observation{Title: "Namespace Pods", Source: "kubernetes/pods", State: "sampled", Format: "json", Payload: `{"pods":[],"fetched_count":0,"truncated":false}`})
		out := EvaluateInvestigationOutcome(inv)
		if !out.Usable || out.Status != StatusCompleted {
			t.Fatalf("successful empty list must be usable: %+v", out)
		}
	})

	t.Run("usable source with unavailable secondary read is partial and usable", func(t *testing.T) {
		inv := NewKindInvestigation("pod", "ctx", "apps", ResourceRef{Kind: "pods", Namespace: "apps", Name: "p", UID: "u1"})
		inv.AddObservation(Observation{Title: "Pod snapshot", Source: "kubernetes/pods", State: "captured", Format: "json", Payload: `{"status":"Running"}`})
		inv.AddObservation(Observation{Title: "Pod events", Source: "kubernetes/events", State: "unavailable", Format: "json", Errors: []string{"403 forbidden"}})
		out := EvaluateInvestigationOutcome(inv)
		if !out.Usable || out.Status != StatusPartial || len(out.Gaps) != 1 {
			t.Fatalf("partial RBAC capture expected usable partial with 1 gap: %+v", out)
		}
	})
}
