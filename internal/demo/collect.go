package demo

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

var _ core.ResourceCollector = (*Backend)(nil)

// CollectInvestigation runs offline synthetic evidence collection for any
// supported resource kind or namespace snapshot, exercising the same bundle
// and citation pipeline as live cluster collectors.
func (b *Backend) CollectInvestigation(ctx context.Context, target core.ResourceRef, container string, onEvent func(string)) *core.Investigation {
	if target.Kind == "pods" {
		return b.CollectCrashLoop(ctx, target, container, onEvent)
	}
	if target.Kind == "namespace" {
		return b.collectDemoNamespace(ctx, target.Namespace, onEvent)
	}
	if target.Kind != "nodes" && target.Namespace == "" {
		target.Namespace = b.Namespace()
	}
	invKind := map[string]string{
		"deployments":  "deployment",
		"statefulsets": "statefulset",
		"daemonsets":   "daemonset",
		"jobs":         "job",
		"services":     "service",
		"nodes":        "node",
	}[target.Kind]
	if invKind == "" {
		invKind = "unsupported"
	}
	inv := core.NewKindInvestigation(invKind, b.ContextName(), target.Namespace, target)
	inv.Limitations = []string{"This is synthetic demonstration evidence, not a live cluster."}
	defer func() {
		inv.FinishedAt = time.Now().UTC()
		if out := core.OutcomeFromContextErr(ctx.Err()); out != nil {
			inv.Outcome = out
			return
		}
		out := core.EvaluateInvestigationOutcome(inv)
		inv.Outcome = &out
	}()

	if invKind == "unsupported" || target.Name == "" {
		inv.AddObservation(core.Observation{
			Title: "Target resource", Source: "kubernetes", Ref: target, State: "unavailable", Format: "json",
			Errors: []string{"Choose a supported demo resource (pod, deployment, statefulset, daemonset, job, service, or node)."},
		})
		return inv
	}
	if onEvent != nil {
		onEvent("Capturing synthetic " + target.Kind + " snapshot")
	}
	res := b.GetResource(ctx, target.Kind, target.Namespace, target.Name)
	if len(res.Errors) > 0 || len(res.Resources) != 1 {
		inv.AddObservation(core.Observation{
			Title: "Target snapshot", Source: "kubernetes/" + target.Kind, Ref: target, State: "unavailable", Format: "json",
			Errors: []string{redact.Text(strings.Join(res.Errors, "; "), 1000)},
		})
		return inv
	}
	obj := res.Resources[0]
	inv.Target = obj.Ref
	inv.Resources = append(inv.Resources, clone(obj))
	payload, _ := json.Marshal(redact.Value(obj, 2000))
	inv.AddObservation(core.Observation{
		Title: capitalize(invKind) + " snapshot", Source: "kubernetes/" + target.Kind, Ref: obj.Ref,
		ResourceVersion: "demo-fixture-1", Query: fmt.Sprintf("GET %s namespace=%s name=%s", obj.Ref.Kind, obj.Ref.Namespace, obj.Ref.Name),
		State: "captured", Format: "json", Payload: string(payload),
	})

	// Capture related demo EndpointSlices + routing analysis for Services.
	if target.Kind == "services" {
		es := b.ListResources(ctx, "endpointslices", obj.Ref.Namespace, "", 30)
		matchedSlices := []core.Resource{}
		totalEP, readyEP := 0, 0
		for _, slice := range es.Resources {
			if slice.Details["service_name"] == obj.Ref.Name {
				matchedSlices = append(matchedSlices, slice)
				inv.Resources = append(inv.Resources, clone(slice))
				if v, ok := slice.Details["endpoint_count"].(float64); ok {
					totalEP += int(v)
				}
				if v, ok := slice.Details["ready_count_sampled"].(float64); ok {
					readyEP += int(v)
				}
			}
		}
		esPayload, _ := json.Marshal(map[string]any{"endpointslices": matchedSlices, "slice_count": len(matchedSlices), "endpoint_count": totalEP, "ready_endpoints": readyEP, "truncated": false})
		inv.AddObservation(core.Observation{
			Title: "Service EndpointSlices", Source: "kubernetes/endpointslices", Ref: obj.Ref,
			State: "sampled", Format: "json", Payload: string(esPayload),
		})
		findings := []string{}
		if totalEP == 0 {
			findings = append(findings, "EndpointSlices contain 0 endpoints for this Service")
		} else if readyEP == 0 {
			findings = append(findings, fmt.Sprintf("EndpointSlices list %d endpoint(s), but 0 are Ready", totalEP))
		}
		analysisPayload, _ := json.Marshal(map[string]any{
			"healthy": len(findings) == 0 && readyEP > 0, "matched_pods": totalEP, "ready_pods": readyEP,
			"total_endpoints": totalEP, "ready_endpoints": readyEP, "findings": findings,
		})
		inv.AddObservation(core.Observation{
			Title: "Service routing analysis", Source: "kubix/routing-analysis", Ref: obj.Ref,
			State: "captured", Format: "json", Payload: string(analysisPayload),
		})
	}

	// Capture related child pods for Deployments.
	if target.Kind == "deployments" {
		pods := b.ListResources(ctx, "pods", obj.Ref.Namespace, obj.Ref.Name, 20)
		for _, p := range pods.Resources {
			inv.Resources = append(inv.Resources, clone(p))
		}
		podPayload, _ := json.Marshal(map[string]any{"pods": pods.Resources, "owned_count": len(pods.Resources), "truncated": false})
		inv.AddObservation(core.Observation{
			Title: "Deployment child Pods", Source: "kubernetes/pods", Ref: obj.Ref,
			State: "sampled", Format: "json", Payload: string(podPayload),
		})
	}

	// Capture demo events matching UID (if any).
	evRes := b.ListResources(ctx, "events", obj.Ref.Namespace, "", 30)
	matchedEvents := []core.Resource{}
	for _, ev := range evRes.Resources {
		involved, _ := ev.Details["involved_object"].(map[string]any)
		if involved["uid"] == obj.Ref.UID {
			matchedEvents = append(matchedEvents, ev)
		}
	}
	evPayload, _ := json.Marshal(map[string]any{"events": matchedEvents, "matched_count": len(matchedEvents), "truncated": false})
	inv.AddObservation(core.Observation{
		Title: capitalize(invKind) + " events", Source: "kubernetes/events", Ref: obj.Ref,
		State: "sampled", Format: "json", Payload: string(evPayload),
	})
	return inv
}

func capitalize(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (b *Backend) collectDemoNamespace(ctx context.Context, namespace string, onEvent func(string)) *core.Investigation {
	if namespace == "" {
		namespace = b.Namespace()
	}
	target := core.ResourceRef{Kind: "namespace", Namespace: namespace, Name: namespace}
	inv := core.NewKindInvestigation("namespace", b.ContextName(), namespace, target)
	inv.Limitations = []string{"This is synthetic demonstration evidence, not a live cluster."}
	defer func() {
		inv.FinishedAt = time.Now().UTC()
		if out := core.OutcomeFromContextErr(ctx.Err()); out != nil {
			inv.Outcome = out
			return
		}
		out := core.EvaluateInvestigationOutcome(inv)
		inv.Outcome = &out
	}()

	if onEvent != nil {
		onEvent("Capturing synthetic namespace snapshot")
	}
	pods := b.ListResources(ctx, "pods", namespace, "", 50)
	unhealthy := []core.Resource{}
	for _, p := range pods.Resources {
		if p.Status != "Running" {
			unhealthy = append(unhealthy, p)
			inv.Resources = append(inv.Resources, clone(p))
		}
	}
	podPayload, _ := json.Marshal(map[string]any{"total_sampled": len(pods.Resources), "unhealthy_count": len(unhealthy), "unhealthy_pods": unhealthy, "truncated": false})
	inv.AddObservation(core.Observation{Title: "Namespace Pods", Source: "kubernetes/pods", Ref: target, State: "sampled", Format: "json", Payload: string(podPayload)})

	deps := b.ListResources(ctx, "deployments", namespace, "", 50)
	degraded := []core.Resource{}
	for _, d := range deps.Resources {
		if d.Status != "Available" {
			degraded = append(degraded, d)
			inv.Resources = append(inv.Resources, clone(d))
		}
	}
	depPayload, _ := json.Marshal(map[string]any{"total_sampled": len(deps.Resources), "degraded_count": len(degraded), "degraded_deployments": degraded, "truncated": false})
	inv.AddObservation(core.Observation{Title: "Namespace Deployments", Source: "kubernetes/deployments", Ref: target, State: "sampled", Format: "json", Payload: string(depPayload)})

	evs := b.ListResources(ctx, "events", namespace, "", 30)
	evPayload, _ := json.Marshal(map[string]any{"events": evs.Resources, "matched_count": len(evs.Resources), "truncated": false})
	inv.AddObservation(core.Observation{Title: "Namespace Warning events", Source: "kubernetes/events", Ref: target, State: "sampled", Format: "json", Payload: string(evPayload)})
	return inv
}
