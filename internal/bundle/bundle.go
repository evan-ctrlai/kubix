// Package bundle indexes captured investigation citations and renders
// deterministic, redacted Markdown and schema-versioned JSON incident bundles
// shared across the TUI, headless CLI (`kubix collect`), and MCP server.
package bundle

import (
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"strings"
	"time"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

const SchemaVersion = "kubix.bundle/v1"

var diagnosticLogLine = regexp.MustCompile(`(?i)(fatal|error|panic|exception|missing|oom|killed|denied|failed|exit)`)

// Bundle is the schema-versioned evidence artifact emitted by `kubix collect`
// and `kubix mcp`. All text and payloads inside Investigation are pre-redacted.
type Bundle struct {
	SchemaVersion    string              `json:"schema_version"`
	KubixVersion     string              `json:"kubix_version,omitempty"`
	GeneratedAt      time.Time           `json:"generated_at"`
	Demo             bool                `json:"demo,omitempty"`
	Context          string              `json:"context"`
	Namespace        string              `json:"namespace,omitempty"`
	Target           core.ResourceRef    `json:"target"`
	RedactionSummary core.RedactionStats `json:"redaction_summary"`
	SummaryMarkdown  string              `json:"summary_markdown"`
	Investigation    *core.Investigation `json:"investigation"`
}

var focusedJSONSpecs = buildFocusedJSONSpecs()

func buildFocusedJSONSpecs() []core.PointerCitationSpec {
	paths := make([]string, 0, 110)
	paths = append(paths,
		"/status",
		"/summary",
		"/details/owners",
		"/details/ready_replicas",
		"/details/desired_replicas",
		"/details/unavailable",
		"/details/succeeded",
		"/details/failed",
		"/details/completions",
		"/details/phase",
		"/details/storage_class",
		"/details/unschedulable",
		"/details/pvc_refs",
		"/ready_endpoints",
		"/total_endpoints",
		"/matched_pods",
		"/ready_pods",
		"/unhealthy_count",
		"/degraded_count",
	)
	for n := range 5 {
		paths = append(paths, fmt.Sprintf("/events/%d/summary", n))
	}
	for n := range 5 {
		paths = append(paths, fmt.Sprintf("/findings/%d", n))
	}
	for n := range 5 {
		paths = append(paths, fmt.Sprintf("/details/conditions/%d/reason", n))
		paths = append(paths, fmt.Sprintf("/details/conditions/%d/message", n))
	}
	for n := range 8 {
		for _, field := range []string{
			"restart_count",
			"ready",
			"state/terminated/reason",
			"state/terminated/exit_code",
			"state/waiting/reason",
			"state/waiting/message",
			"last_state/terminated/reason",
			"last_state/terminated/exit_code",
			"resources/limits/memory",
		} {
			paths = append(paths, fmt.Sprintf("/details/containers/%d/%s", n, field))
		}
	}
	specs := make([]core.PointerCitationSpec, len(paths))
	for i, path := range paths {
		label := strings.ReplaceAll(path[strings.LastIndex(path, "/")+1:], "_", " ")
		specs[i] = core.PointerCitationSpec{Pointer: path, LabelSuffix: " · " + label}
	}
	return specs
}

// AddFocusedCitations indexes narrow JSON pointer and diagnostic log-line
// citations on inv (idempotently skipping already-registered pointers/lines).
func AddFocusedCitations(inv *core.Investigation) {
	if inv == nil {
		return
	}
	existing := make(map[string]bool, len(inv.Citations))
	for _, c := range inv.Citations {
		if c.JSONPointer != "" {
			existing[c.ObservationID+"|p|"+c.JSONPointer] = true
		} else if c.LineStart > 0 {
			existing[fmt.Sprintf("%s|l|%d:%d", c.ObservationID, c.LineStart, c.LineEnd)] = true
		}
	}
	for _, o := range inv.Observations {
		if o.State == "unavailable" || o.State == "changed" {
			continue
		}
		if o.Format == "json" {
			// Filter out already-indexed pointers so repeated calls stay idempotent.
			var specs []core.PointerCitationSpec
			if len(existing) == 0 {
				specs = focusedJSONSpecs
			} else {
				specs = make([]core.PointerCitationSpec, 0, len(focusedJSONSpecs))
				for _, s := range focusedJSONSpecs {
					if !existing[o.ID+"|p|"+s.Pointer] {
						specs = append(specs, s)
					}
				}
			}
			for _, added := range inv.AddJSONCitations(o.ID, o.Title, specs) {
				existing[added.ObservationID+"|p|"+added.JSONPointer] = true
			}
		} else if o.Format == "log" && o.Payload != "" {
			lines := strings.Split(strings.TrimSuffix(o.Payload, "\n"), "\n")
			chosen := []int{}
			for n, line := range lines {
				if diagnosticLogLine.MatchString(line) {
					chosen = append(chosen, n+1)
					if len(chosen) == 3 {
						break
					}
				}
			}
			if len(chosen) == 0 {
				chosen = []int{1}
			}
			for _, line := range chosen {
				key := fmt.Sprintf("%s|l|%d:%d", o.ID, line, line)
				if existing[key] {
					continue
				}
				if _, err := inv.AddCitation(core.EvidenceCitation{ObservationID: o.ID, Label: fmt.Sprintf("%s · line %d", o.Title, line), LineStart: line, LineEnd: line}); err == nil {
					existing[key] = true
				}
			}
		}
	}
}

// Build packages a cloned, citation-indexed Investigation into a schema-versioned Bundle.
func Build(inv *core.Investigation, kubixVersion string, demo bool) Bundle {
	cloned := inv.Clone()
	if cloned == nil {
		cloned = core.NewKindInvestigation("empty", "", "", core.ResourceRef{})
	}
	if cloned.FinishedAt.IsZero() {
		cloned.FinishedAt = time.Now().UTC()
	}
	AddFocusedCitations(cloned)
	summary := DeterministicSummary(cloned)
	if demo && !strings.HasPrefix(summary, "**Synthetic demo evidence.**") {
		summary = "**Synthetic demo evidence.**\n\n" + summary
	}
	return Bundle{
		SchemaVersion:    SchemaVersion,
		KubixVersion:     kubixVersion,
		GeneratedAt:      cloned.FinishedAt.UTC(),
		Demo:             demo,
		Context:          redact.Text(cloned.Context, 200),
		Namespace:        redact.Text(cloned.Namespace, 100),
		Target:           cloned.Target,
		RedactionSummary: cloned.Redactions,
		SummaryMarkdown:  redact.Text(summary, 16000),
		Investigation:    cloned,
	}
}

// RenderMarkdown formats a Bundle for Slack, Jira, PagerDuty, or terminal pipes.
// When verbose is false, output stays concise and handover-ready with a single
// header line and above-the-fold top findings; when verbose is true, captured
// source excerpts and metadata are appended.
func RenderMarkdown(b Bundle, verbose bool) string {
	var out strings.Builder
	scope := b.Target.DisplayName()
	if b.Target.Kind == "namespace" {
		scope = "namespace/" + b.Target.Name
	}
	r := b.RedactionSummary
	// One-line scannable handover header (target, context, UTC timestamp, redactions).
	out.WriteString(fmt.Sprintf("**Kubix Incident Bundle** · `%s` · ctx `%s` · `%s` · `%d redacted`\n",
		InlineCapture(scope), InlineCapture(b.Context), b.GeneratedAt.UTC().Format(time.RFC3339), r.Total()))
	if top := topFindingsLine(b.Investigation); top != "" {
		out.WriteString("**Top findings:** " + top + "\n")
	}
	if b.Investigation != nil {
		out.WriteString(fmt.Sprintf("`%s` · %d sources · %d citations\n",
			InlineCapture(b.Investigation.ID), len(b.Investigation.Observations), len(b.Investigation.Citations)))
	}
	out.WriteString("\n")
	out.WriteString(strings.TrimSpace(b.SummaryMarkdown))
	out.WriteString("\n")

	if verbose && b.Investigation != nil && len(b.Investigation.Observations) > 0 {
		out.WriteString("\n**Captured sources**\n")
		for _, o := range b.Investigation.Observations {
			out.WriteString(fmt.Sprintf("- `%s` **%s** (%s, `%s`)\n", o.ID, Prose(o.Title, 120), o.State, o.Source))
			if o.Format == "log" && o.Payload != "" {
				lines := strings.Split(strings.TrimSuffix(o.Payload, "\n"), "\n")
				preview := lines[:min(len(lines), 15)]
				out.WriteString("  ```text\n")
				for _, l := range preview {
					out.WriteString("  " + redact.Text(l, 500) + "\n")
				}
				if len(lines) > len(preview) {
					out.WriteString(fmt.Sprintf("  ... (%d more lines in JSON bundle)\n", len(lines)-len(preview)))
				}
				out.WriteString("  ```\n")
			}
		}
	}

	out.WriteString(fmt.Sprintf("\n---\n*Redaction: %d secret(s) scrubbed, %d sensitive key(s) redacted, %d terminal control(s) stripped, %d truncation(s). Strictly read-only (zero Secret objects read). Best-effort redaction—review before sharing externally.*\n",
		r.SecretsRedacted, r.SensitiveKeysRedacted, r.ControlsStripped, r.Truncations))
	return out.String()
}

func topFindingsLine(inv *core.Investigation) string {
	if inv == nil {
		return ""
	}
	if IsHealthyCapture(inv) {
		return "No active failure observed at capture time"
	}
	highlights := []string{}
	for _, o := range inv.Observations {
		if o.Format != "json" || (o.State != "captured" && o.State != "sampled") {
			continue
		}
		var root any
		if json.Unmarshal([]byte(o.Payload), &root) != nil {
			continue
		}
		switch {
		case o.Source == "kubernetes/pods" && o.Ref == inv.Target:
			status, _ := core.ResolveJSONPointer(root, "/status")
			summary, _ := core.ResolveJSONPointer(root, "/summary")
			if status != nil {
				part := InlineCapture(fmt.Sprint(status))
				if summary != nil && fmt.Sprint(summary) != "" {
					part += " (" + InlineCapture(fmt.Sprint(summary)) + ")"
				}
				highlights = append(highlights, part)
			}
		case (o.Source == "kubernetes/deployments" || o.Source == "kubernetes/statefulsets" || o.Source == "kubernetes/daemonsets" || o.Source == "kubernetes/jobs") && o.Ref == inv.Target:
			status, _ := core.ResolveJSONPointer(root, "/status")
			summary, _ := core.ResolveJSONPointer(root, "/summary")
			if status != nil {
				highlights = append(highlights, InlineCapture(fmt.Sprint(status))+" ("+InlineCapture(fmt.Sprint(summary))+")")
			}
		case o.Source == "kubix/routing-analysis":
			if f0, ok := core.ResolveJSONPointer(root, "/findings/0"); ok {
				highlights = append(highlights, InlineCapture(fmt.Sprint(f0)))
			}
		case o.Source == "kubernetes/nodes" && o.Ref == inv.Target:
			status, _ := core.ResolveJSONPointer(root, "/status")
			if status != nil {
				highlights = append(highlights, "Node "+InlineCapture(fmt.Sprint(status)))
			}
			if u, ok := core.ResolveJSONPointer(root, "/details/unschedulable"); ok && fmt.Sprint(u) == "true" {
				highlights = append(highlights, "cordoned")
			}
		case inv.Kind == "namespace" && o.Source == "kubernetes/pods":
			if cnt, ok := core.ResolveJSONPointer(root, "/unhealthy_count"); ok {
				highlights = append(highlights, InlineCapture(fmt.Sprint(cnt))+" unhealthy Pod(s)")
			}
		case inv.Kind == "namespace" && o.Source == "kubernetes/deployments":
			if cnt, ok := core.ResolveJSONPointer(root, "/degraded_count"); ok {
				highlights = append(highlights, InlineCapture(fmt.Sprint(cnt))+" degraded Deployment(s)")
			}
		}
		if len(highlights) >= 3 {
			break
		}
	}
	return strings.Join(highlights, " · ")
}

// RenderJSON encodes a Bundle as indented UTF-8 JSON.
func RenderJSON(b Bundle) ([]byte, error) {
	return json.MarshalIndent(b, "", "  ")
}

// DeterministicSummary renders a concise, cited observation report for any
// investigation kind without invoking a language model.
func DeterministicSummary(inv *core.Investigation) string {
	if inv == nil {
		return "No captured evidence."
	}
	type obsPointer struct{ obsID, pointer string }
	citationIDByPointer := make(map[obsPointer]string, len(inv.Citations))
	for _, c := range inv.Citations {
		if c.JSONPointer != "" {
			key := obsPointer{c.ObservationID, c.JSONPointer}
			if _, exists := citationIDByPointer[key]; !exists {
				citationIDByPointer[key] = c.ID
			}
		}
	}
	obsByID := make(map[string]*core.Observation, len(inv.Observations))
	for idx := range inv.Observations {
		obsByID[inv.Observations[idx].ID] = &inv.Observations[idx]
	}
	find := func(obsID string, root any, pointer string) (string, string) {
		id, ok := citationIDByPointer[obsPointer{obsID, pointer}]
		if !ok {
			return "", ""
		}
		value, found := core.ResolveJSONPointer(root, pointer)
		if !found {
			return "", ""
		}
		return InlineCapture(fmt.Sprint(value)), " [" + id + "]"
	}

	facts, owners, events := []string{}, []string{}, []string{}
	for _, o := range inv.Observations {
		if o.State != "captured" && o.State != "sampled" {
			continue
		}
		if o.Format != "json" {
			continue
		}
		var root any
		if json.Unmarshal([]byte(o.Payload), &root) != nil {
			continue
		}

		switch {
		case o.Source == "kubernetes/events":
			if summary, cited := find(o.ID, root, "/events/0/summary"); cited != "" {
				events = append(events, "A related event reports: "+summary+"."+cited)
			}

		case o.Source == "kubernetes/pods" && o.Ref.Kind == "pods" && o.Ref == inv.Target:
			status, cited := find(o.ID, root, "/status")
			if cited != "" {
				facts = append(facts, "At capture, pod `"+InlineCapture(o.Ref.Name)+"` was **"+status+"**."+cited)
			}
			// Surface unschedulable or pod-level failure condition if present.
			for n := range 5 {
				cType, _ := core.ResolveJSONPointer(root, fmt.Sprintf("/details/conditions/%d/type", n))
				cStatus, _ := core.ResolveJSONPointer(root, fmt.Sprintf("/details/conditions/%d/status", n))
				if fmt.Sprint(cType) == "PodScheduled" && fmt.Sprint(cStatus) == "False" {
					reason, rc := find(o.ID, root, fmt.Sprintf("/details/conditions/%d/reason", n))
					msg, mc := find(o.ID, root, fmt.Sprintf("/details/conditions/%d/message", n))
					if rc != "" || mc != "" {
						facts = append(facts, "Scheduling blocked ("+reason+"): "+msg+rc+mc)
					}
				}
			}
			for n := range 8 {
				prefix := fmt.Sprintf("/details/containers/%d/", n)
				name, _ := core.ResolveJSONPointer(root, prefix+"name")
				cKind, _ := core.ResolveJSONPointer(root, prefix+"kind")
				restarts, rc := find(o.ID, root, prefix+"restart_count")
				waitReason, wrc := find(o.ID, root, prefix+"state/waiting/reason")
				waitMsg, wmc := find(o.ID, root, prefix+"state/waiting/message")
				reason, reasonCitation := find(o.ID, root, prefix+"last_state/terminated/reason")
				exit, exitCitation := find(o.ID, root, prefix+"last_state/terminated/exit_code")
				memLimit, memCit := find(o.ID, root, prefix+"resources/limits/memory")
				terminationLabel := "last termination"
				if currentReason, currentRef := find(o.ID, root, prefix+"state/terminated/reason"); currentRef != "" {
					reason, reasonCitation = currentReason, currentRef
					exit, exitCitation = find(o.ID, root, prefix+"state/terminated/exit_code")
					terminationLabel = "current termination"
				}
				if rc == "" && reasonCitation == "" && exitCitation == "" && wrc == "" {
					continue
				}
				label := "Container"
				if fmt.Sprint(cKind) == "init" {
					label = "Init container"
				}
				text := label + " `" + InlineCapture(fmt.Sprint(name)) + "`"
				if rc != "" {
					text += " has " + restarts + " restarts" + rc
				}
				if wrc != "" && waitReason != "CrashLoopBackOff" {
					text += "; waiting: " + waitReason + wrc
					if wmc != "" && waitMsg != "" {
						text += " (" + waitMsg + ")" + wmc
					}
				}
				if reasonCitation != "" {
					text += "; " + terminationLabel + ": " + reason + reasonCitation
				}
				if exitCitation != "" {
					text += " (exit " + exit + ")" + exitCitation
				}
				if (reason == "OOMKilled" || exit == "137") && memCit != "" {
					text += "; memory limit: " + memLimit + memCit
				}
				facts = append(facts, text+".")
				if len(facts) >= 4 {
					break
				}
			}

		case o.Source == "kubernetes/persistentvolumeclaims":
			phase, pc := find(o.ID, root, "/details/phase")
			if pc != "" {
				sc, scc := find(o.ID, root, "/details/storage_class")
				line := "Referenced PVC `" + InlineCapture(o.Ref.Name) + "` is **" + phase + "**" + pc
				if scc != "" && sc != "" {
					line += " (storageClass `" + sc + "`)" + scc
				}
				facts = append(facts, line+".")
			}

		case o.Source == "kubernetes/deployments" && o.Ref == inv.Target,
			o.Source == "kubernetes/statefulsets" && o.Ref == inv.Target,
			o.Source == "kubernetes/daemonsets" && o.Ref == inv.Target,
			o.Source == "kubernetes/jobs" && o.Ref == inv.Target:
			status, sc := find(o.ID, root, "/status")
			summary, sumc := find(o.ID, root, "/summary")
			if sc != "" || sumc != "" {
				facts = append(facts, fmt.Sprintf("At capture, %s `%s` was **%s** (%s).%s%s",
					singularKind(o.Ref.Kind), InlineCapture(o.Ref.Name), status, summary, sc, sumc))
			}
			for n := range 5 {
				cStatus, _ := core.ResolveJSONPointer(root, fmt.Sprintf("/details/conditions/%d/status", n))
				cType, _ := core.ResolveJSONPointer(root, fmt.Sprintf("/details/conditions/%d/type", n))
				if fmt.Sprint(cStatus) == "False" || fmt.Sprint(cType) == "Failed" || fmt.Sprint(cType) == "ReplicaFailure" {
					reason, rc := find(o.ID, root, fmt.Sprintf("/details/conditions/%d/reason", n))
					msg, mc := find(o.ID, root, fmt.Sprintf("/details/conditions/%d/message", n))
					if rc != "" && reason != "" {
						facts = append(facts, fmt.Sprintf("Condition %s (%s): %s.%s%s", InlineCapture(fmt.Sprint(cType)), reason, msg, rc, mc))
					}
				}
			}

		case o.Source == "kubernetes/services" && o.Ref == inv.Target:
			status, sc := find(o.ID, root, "/status")
			summary, sumc := find(o.ID, root, "/summary")
			if sc != "" || sumc != "" {
				facts = append(facts, fmt.Sprintf("Captured Service `%s` (%s): %s.%s%s", InlineCapture(o.Ref.Name), status, summary, sc, sumc))
			}

		case o.Source == "kubix/routing-analysis":
			for n := range 5 {
				finding, fc := find(o.ID, root, fmt.Sprintf("/findings/%d", n))
				if fc != "" {
					facts = append(facts, finding+"."+fc)
				}
			}
			readyEP, rec := find(o.ID, root, "/ready_endpoints")
			totalEP, tec := find(o.ID, root, "/total_endpoints")
			matched, mc := find(o.ID, root, "/matched_pods")
			if rec != "" && tec != "" {
				line := fmt.Sprintf("EndpointSlices report %s/%s ready endpoints%s%s", readyEP, totalEP, rec, tec)
				if mc != "" {
					line += fmt.Sprintf(" across %s selector-matched Pod(s)%s", matched, mc)
				}
				facts = append(facts, line+".")
			}

		case o.Source == "kubernetes/nodes":
			status, sc := find(o.ID, root, "/status")
			summary, sumc := find(o.ID, root, "/summary")
			if sc != "" {
				facts = append(facts, fmt.Sprintf("Node `%s` was **%s** (%s).%s%s", InlineCapture(o.Ref.Name), status, summary, sc, sumc))
			}
			if unsched, uc := find(o.ID, root, "/details/unschedulable"); uc != "" && unsched == "true" {
				facts = append(facts, "Node `"+InlineCapture(o.Ref.Name)+"` is cordoned (`unschedulable=true`)."+uc)
			}
			for n := range 5 {
				cType, _ := core.ResolveJSONPointer(root, fmt.Sprintf("/details/conditions/%d/type", n))
				cStatus, _ := core.ResolveJSONPointer(root, fmt.Sprintf("/details/conditions/%d/status", n))
				ct := fmt.Sprint(cType)
				if (ct == "MemoryPressure" || ct == "DiskPressure" || ct == "PIDPressure" || ct == "NetworkUnavailable") && fmt.Sprint(cStatus) == "True" {
					reason, rc := find(o.ID, root, fmt.Sprintf("/details/conditions/%d/reason", n))
					facts = append(facts, fmt.Sprintf("Node condition `%s=True` (%s).%s", ct, reason, rc))
				}
			}

		case o.Ref.Kind == "replicasets" || o.Ref.Kind == "deployments" || o.Ref.Kind == "statefulsets" || o.Ref.Kind == "daemonsets" || o.Ref.Kind == "jobs" || o.Ref.Kind == "cronjobs":
			summary, cited := find(o.ID, root, "/summary")
			if cited != "" {
				owners = append(owners, "Captured owning "+singularKind(o.Ref.Kind)+" `"+InlineCapture(o.Ref.Name)+"`: "+summary+"."+cited)
			}

		case inv.Kind == "namespace" && o.Source == "kubernetes/pods":
			if cnt, cc := find(o.ID, root, "/unhealthy_count"); cc != "" {
				facts = append(facts, "Namespace Pods sample found **"+cnt+"** unhealthy/restarting Pod(s)."+cc)
			}

		case inv.Kind == "namespace" && o.Source == "kubernetes/deployments":
			if cnt, cc := find(o.ID, root, "/degraded_count"); cc != "" {
				facts = append(facts, "Namespace Deployments sample found **"+cnt+"** degraded/progressing Deployment(s)."+cc)
			}
		}
	}

	// Include up to 2 distinct diagnostic log excerpts.
	seenLogs := map[string]bool{}
	logLines := map[string][]string{}
	logCount := 0
	for _, c := range OrderedCaptureCitations(inv) {
		if c.LineStart == 0 {
			continue
		}
		o := obsByID[c.ObservationID]
		if o == nil || o.Format != "log" || o.Payload == "" || (o.State != "captured" && o.State != "sampled") {
			continue
		}
		lines, seen := logLines[o.ID]
		if !seen {
			lines = strings.Split(strings.TrimSuffix(o.Payload, "\n"), "\n")
			logLines[o.ID] = lines
		}
		if c.LineStart < 1 || c.LineEnd < c.LineStart || c.LineEnd > len(lines) {
			continue
		}
		line := InlineCapture(strings.Join(lines[c.LineStart-1:c.LineEnd], "\n"))
		logKey := o.ID + ":" + line
		if seenLogs[logKey] {
			continue
		}
		seenLogs[logKey] = true
		facts = append(facts, Prose(o.Title, 200)+" report: `"+line+"`. ["+c.ID+"]")
		logCount++
		if logCount == 2 {
			break
		}
	}
	facts = append(facts, owners...)
	facts = append(facts, events...)

	healthy := IsHealthyCapture(inv)
	var out strings.Builder
	heading := investigationHeading(inv, healthy)
	out.WriteString(heading + "\n\n**Captured observations**\n")
	if len(facts) == 0 {
		out.WriteString("- No diagnostic fields or log excerpts were captured. Open the evidence records for the unavailable reads.\n")
	}
	for _, fact := range facts[:min(len(facts), 8)] {
		out.WriteString("- " + fact + "\n")
	}
	if healthy {
		out.WriteString("- No active failure, restarts, or warning events were observed in this capture.\n")
	}
	out.WriteString(GapsSection(inv))
	previousLogsUnavailable := false
	for _, observation := range inv.Observations {
		if LogStream(observation) == "previous" &&
			(observation.State == "unavailable" || observation.State == "changed") {
			previousLogsUnavailable = true
			break
		}
	}
	if previousLogsUnavailable {
		out.WriteString("\nAn unavailable previous-log sample leaves earlier container output unknown; missing logs do not prove no failure occurred.\n")
	}
	if healthy {
		out.WriteString("\nThis capture does not establish a root cause or prove that no historical failure occurred. No changes were executed.")
	} else {
		out.WriteString("\n**Next checks**\n- Compare the cited states, events, and errors with the intended workload configuration. Configuration and Secret values were not inspected.\n- Resolve unavailable reads or sampling gaps before deciding on a cause.\n\nThis capture does not establish a root cause. No changes were executed.")
	}
	return out.String()
}

func investigationHeading(inv *core.Investigation, healthy bool) string {
	name := InlineCapture(inv.Target.Name)
	switch inv.Kind {
	case "deployment":
		return "**Deployment investigation · " + name + "**"
	case "statefulset":
		return "**StatefulSet investigation · " + name + "**"
	case "daemonset":
		return "**DaemonSet investigation · " + name + "**"
	case "job":
		return "**Job investigation · " + name + "**"
	case "service":
		return "**Service routing investigation · " + name + "**"
	case "node":
		return "**Node health investigation · " + name + "**"
	case "namespace":
		return "**Namespace incident snapshot · " + name + "**"
	default:
		if healthy {
			return "**Pod investigation · " + name + "**"
		}
		return "**CrashLoop investigation · " + name + "**"
	}
}

func singularKind(kind string) string {
	switch kind {
	case "pods":
		return "Pod"
	case "replicasets":
		return "ReplicaSet"
	case "deployments":
		return "Deployment"
	case "statefulsets":
		return "StatefulSet"
	case "daemonsets":
		return "DaemonSet"
	case "jobs":
		return "Job"
	case "cronjobs":
		return "CronJob"
	case "services":
		return "Service"
	case "nodes":
		return "Node"
	default:
		return kind
	}
}

// IsHealthyCapture returns true when the captured target shows healthy status
// with zero active failures, restarts, warning events, or error log lines.
func IsHealthyCapture(inv *core.Investigation) bool {
	if inv == nil {
		return false
	}
	if inv.Kind == "namespace" {
		return false
	}
	targetHealthy := false
	for _, o := range inv.Observations {
		if o.Format == "log" && (o.State == "captured" || o.State == "sampled") && diagnosticLogLine.MatchString(o.Payload) {
			return false
		}
		if o.Source == "kubernetes/events" && o.Format == "json" && (o.State == "captured" || o.State == "sampled") {
			var ev struct {
				Events []core.Resource `json:"events"`
			}
			if json.Unmarshal([]byte(o.Payload), &ev) == nil {
				for _, e := range ev.Events {
					if strings.EqualFold(e.Status, "Warning") {
						return false
					}
				}
			}
		}
		if o.Format != "json" || o.State != "captured" {
			continue
		}
		switch {
		case o.Source == "kubernetes/pods" && inv.Target.Kind == "pods":
			var r core.Resource
			if json.Unmarshal([]byte(o.Payload), &r) != nil || r.Ref != inv.Target {
				continue
			}
			if r.Status != "Running" {
				return false
			}
			cs, ok := r.Details["containers"].([]any)
			if !ok || len(cs) == 0 {
				return false
			}
			for _, raw := range cs {
				c, ok := raw.(map[string]any)
				if !ok {
					return false
				}
				ready, rok := c["ready"].(bool)
				count, cok := c["restart_count"].(float64)
				if !rok || !ready || !cok || count != 0 {
					return false
				}
			}
			targetHealthy = true

		case (o.Source == "kubernetes/deployments" || o.Source == "kubernetes/statefulsets" || o.Source == "kubernetes/daemonsets" || o.Source == "kubernetes/jobs") && o.Ref == inv.Target:
			var r core.Resource
			if json.Unmarshal([]byte(o.Payload), &r) != nil || r.Ref != inv.Target {
				continue
			}
			if r.Status == "Available" || r.Status == "Ready" || r.Status == "Complete" {
				targetHealthy = true
			} else {
				return false
			}

		case o.Source == "kubix/routing-analysis" && inv.Target.Kind == "services":
			var analysis map[string]any
			if json.Unmarshal([]byte(o.Payload), &analysis) == nil {
				if h, ok := analysis["healthy"].(bool); ok {
					if !h {
						return false
					}
					targetHealthy = true
				}
			}

		case o.Source == "kubernetes/nodes" && inv.Target.Kind == "nodes":
			var r core.Resource
			if json.Unmarshal([]byte(o.Payload), &r) != nil || r.Ref != inv.Target {
				continue
			}
			if r.Status != "Ready" || r.Details["unschedulable"] == true {
				return false
			}
			if conds, ok := r.Details["conditions"].([]any); ok {
				for _, raw := range conds {
					cm, _ := raw.(map[string]any)
					ct, _ := cm["type"].(string)
					cs, _ := cm["status"].(string)
					if (ct == "MemoryPressure" || ct == "DiskPressure" || ct == "PIDPressure" || ct == "NetworkUnavailable") && cs == "True" {
						return false
					}
				}
			}
			targetHealthy = true
		}
	}
	return targetHealthy
}

// OrderedCaptureCitations prioritizes narrow log lines, then JSON pointers,
// then broad full-observation snapshots.
func OrderedCaptureCitations(inv *core.Investigation) []core.EvidenceCitation {
	ordered := make([]core.EvidenceCitation, 0, len(inv.Citations))
	for _, c := range inv.Citations {
		if c.LineStart > 0 {
			ordered = append(ordered, c)
		}
	}
	for _, c := range inv.Citations {
		if c.JSONPointer != "" {
			ordered = append(ordered, c)
		}
	}
	for _, c := range inv.Citations {
		if c.JSONPointer == "" && c.LineStart == 0 {
			ordered = append(ordered, c)
		}
	}
	return ordered
}

// LogStream extracts collector provenance ("current" / "previous") from metadata.
func LogStream(o core.Observation) string {
	if o.Source != "kubernetes/pods/log" {
		return ""
	}
	for _, field := range strings.Fields(o.Query) {
		if field == "previous=true" {
			return "previous"
		}
		if field == "previous=false" {
			return "current"
		}
	}
	if o.Query != "" {
		return "unknown"
	}
	title := strings.ToLower(o.Title)
	if strings.HasPrefix(title, "previous logs") || strings.HasPrefix(title, "previous container logs") {
		return "previous"
	}
	if strings.HasPrefix(title, "current logs") || strings.HasPrefix(title, "current container logs") {
		return "current"
	}
	return "unknown"
}

func InlineCapture(value string) string {
	return strings.ReplaceAll(Prose(value, 400), "`", "'")
}

// Prose decodes HTML entities once and neutralizes brackets/ampersands so
// untrusted cluster text cannot forge clickable [E#] evidence citations.
func Prose(value string, maxChars int) string {
	value = html.UnescapeString(value)
	value = strings.NewReplacer("&", "＆", "[", "［", "]", "］").Replace(value)
	return strings.ReplaceAll(redact.Text(value, maxChars), "\n", " ")
}

func GapsSection(inv *core.Investigation) string {
	items := []string{}
	seen := map[string]bool{}
	add := func(text, citation string) {
		text = Prose(text, 1000)
		if text != "" && !seen[text] {
			seen[text] = true
			items = append(items, "- "+text+citation)
		}
	}
	sampled := false
	for _, o := range inv.Observations {
		sampled = sampled || o.State == "sampled"
		if o.State == "unavailable" || o.State == "changed" || len(o.Errors) > 0 {
			id := ""
			for _, c := range inv.Citations {
				if c.ObservationID == o.ID && c.JSONPointer == "" && c.LineStart == 0 {
					id = " [" + c.ID + "]"
					break
				}
			}
			add(o.Title+" ("+o.State+"): "+strings.Join(o.Errors, "; "), id)
		}
		for _, note := range o.Notes {
			lower := strings.ToLower(note)
			if strings.Contains(lower, "truncat") || strings.Contains(lower, "incomplete") || strings.Contains(lower, "partial") {
				add(note, "")
			}
		}
	}
	if sampled {
		add("Logs and events are bounded samples; capture times, queries and exact limits are available in the evidence viewer.", "")
	}
	for _, limitation := range inv.Limitations {
		add(limitation, "")
	}
	if len(items) == 0 {
		return ""
	}
	return "\n**Gaps and limits**\n" + strings.Join(items, "\n") + "\n"
}
