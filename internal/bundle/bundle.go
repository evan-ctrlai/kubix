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

var (
	diagnosticLogLine = regexp.MustCompile(`(?i)(fatal|error|panic|exception|missing|oom|killed|denied|failed|exit)`)
	proseReplacer     = strings.NewReplacer(redact.Redacted, redact.Redacted, "[TRUNCATED]", "[TRUNCATED]", "&", "＆", "[", "［", "]", "］")
)

// Bundle is the schema-versioned evidence artifact emitted by `kubix collect`
// and `kubix mcp`. All text and payloads inside Investigation are pre-redacted.
type Bundle struct {
	SchemaVersion        string              `json:"schema_version"`
	KubixVersion         string              `json:"kubix_version,omitempty"`
	GeneratedAt          time.Time           `json:"generated_at"`
	Demo                 bool                `json:"demo,omitempty"`
	UntrustedClusterData bool                `json:"untrusted_cluster_data"`
	Context              string              `json:"context"`
	Namespace            string              `json:"namespace,omitempty"`
	Target               core.ResourceRef    `json:"target"`
	RedactionSummary     core.RedactionStats `json:"redaction_summary"`
	SummaryMarkdown      string              `json:"summary_markdown"`
	Investigation        *core.Investigation `json:"investigation"`

	topFindings    string
	hasTopFindings bool
}

type obsPointerKey struct {
	obsID   string
	pointer string
}

type obsLineKey struct {
	obsID string
	start int
	end   int
}

var (
	focusedJSONSpecs  = buildFocusedJSONSpecs()
	findingPtrs       = [5]string{"/findings/0", "/findings/1", "/findings/2", "/findings/3", "/findings/4"}
	condTypePtrs      = [5]string{"/details/conditions/0/type", "/details/conditions/1/type", "/details/conditions/2/type", "/details/conditions/3/type", "/details/conditions/4/type"}
	condStatusPtrs    = [5]string{"/details/conditions/0/status", "/details/conditions/1/status", "/details/conditions/2/status", "/details/conditions/3/status", "/details/conditions/4/status"}
	condReasonPtrs    = [5]string{"/details/conditions/0/reason", "/details/conditions/1/reason", "/details/conditions/2/reason", "/details/conditions/3/reason", "/details/conditions/4/reason"}
	condMsgPtrs       = [5]string{"/details/conditions/0/message", "/details/conditions/1/message", "/details/conditions/2/message", "/details/conditions/3/message", "/details/conditions/4/message"}
	containerPrefixes = [8]string{
		"/details/containers/0/", "/details/containers/1/", "/details/containers/2/", "/details/containers/3/",
		"/details/containers/4/", "/details/containers/5/", "/details/containers/6/", "/details/containers/7/",
	}
)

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

type parsedObservation struct {
	root any
	ok   bool
}

func parseJSONObservations(inv *core.Investigation) []parsedObservation {
	if inv == nil || len(inv.Observations) == 0 {
		return nil
	}
	parsed := make([]parsedObservation, len(inv.Observations))
	for idx, o := range inv.Observations {
		if o.Format != "json" || o.State == "unavailable" || o.State == "changed" || o.Payload == "" {
			continue
		}
		var root any
		if json.Unmarshal([]byte(o.Payload), &root) == nil {
			parsed[idx] = parsedObservation{root: root, ok: true}
		}
	}
	return parsed
}

// AddFocusedCitations indexes narrow JSON pointer and diagnostic log-line
// citations on inv (idempotently skipping already-registered pointers/lines).
func AddFocusedCitations(inv *core.Investigation) {
	if inv == nil {
		return
	}
	addFocusedCitationsParsed(inv, parseJSONObservations(inv))
}

func addFocusedCitationsParsed(inv *core.Investigation, parsed []parsedObservation) {
	if inv == nil {
		return
	}
	var existingPtrs map[obsPointerKey]bool
	var existingLines map[obsLineKey]bool
	for _, c := range inv.Citations {
		if c.JSONPointer != "" {
			if existingPtrs == nil {
				existingPtrs = make(map[obsPointerKey]bool, len(inv.Citations))
			}
			existingPtrs[obsPointerKey{c.ObservationID, c.JSONPointer}] = true
		} else if c.LineStart > 0 {
			if existingLines == nil {
				existingLines = make(map[obsLineKey]bool, 8)
			}
			existingLines[obsLineKey{c.ObservationID, c.LineStart, c.LineEnd}] = true
		}
	}
	var filteredSpecs []core.PointerCitationSpec
	for idx, o := range inv.Observations {
		if o.State == "unavailable" || o.State == "changed" {
			continue
		}
		if o.Format == "json" {
			if idx >= len(parsed) || !parsed[idx].ok {
				continue
			}
			root := parsed[idx].root
			specs := focusedJSONSpecs
			if len(existingPtrs) > 0 {
				filteredSpecs = filteredSpecs[:0]
				for _, s := range focusedJSONSpecs {
					if !existingPtrs[obsPointerKey{o.ID, s.Pointer}] {
						filteredSpecs = append(filteredSpecs, s)
					}
				}
				specs = filteredSpecs
			}
			for _, added := range inv.AddJSONCitationsParsed(o.ID, o.Title, root, specs) {
				if existingPtrs == nil {
					existingPtrs = make(map[obsPointerKey]bool, 32)
				}
				existingPtrs[obsPointerKey{added.ObservationID, added.JSONPointer}] = true
			}
		} else if o.Format == "log" && o.Payload != "" {
			lines := strings.Split(strings.TrimSuffix(o.Payload, "\n"), "\n")
			chosen := make([]int, 0, 3)
			for n, line := range lines {
				if diagnosticLogLine.MatchString(line) {
					chosen = append(chosen, n+1)
					if len(chosen) == 3 {
						break
					}
				}
			}
			if len(chosen) == 0 {
				chosen = append(chosen, 1)
			}
			for _, line := range chosen {
				key := obsLineKey{o.ID, line, line}
				if existingLines != nil && existingLines[key] {
					continue
				}
				if _, err := inv.AddCitation(core.EvidenceCitation{ObservationID: o.ID, Label: fmt.Sprintf("%s · line %d", o.Title, line), LineStart: line, LineEnd: line}); err == nil {
					if existingLines == nil {
						existingLines = make(map[obsLineKey]bool, 4)
					}
					existingLines[key] = true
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
	parsed := parseJSONObservations(cloned)
	addFocusedCitationsParsed(cloned, parsed)
	healthy := isHealthyCaptureParsed(cloned, parsed)
	summary := deterministicSummaryParsed(cloned, parsed, healthy)
	if demo && !strings.HasPrefix(summary, "**Synthetic demo evidence.**") {
		summary = "**Synthetic demo evidence.**\n\n" + summary
	}
	return Bundle{
		SchemaVersion:        SchemaVersion,
		KubixVersion:         kubixVersion,
		GeneratedAt:          cloned.FinishedAt.UTC(),
		Demo:                 demo,
		UntrustedClusterData: true,
		Context:              redact.Text(cloned.Context, 200),
		Namespace:            redact.Text(cloned.Namespace, 100),
		Target:               cloned.Target,
		RedactionSummary:     cloned.Redactions,
		SummaryMarkdown:      redact.Text(summary, 16000),
		Investigation:        cloned,
		topFindings:          topFindingsLineParsed(cloned, parsed, healthy),
		hasTopFindings:       true,
	}
}

// RenderMarkdown formats a Bundle for Slack, Jira, PagerDuty, or terminal pipes.
// When verbose is false, output stays concise and handover-ready with a single
// header line and above-the-fold top findings; when verbose is true, captured
// source excerpts and metadata are appended.
func RenderMarkdown(b Bundle, verbose bool) string {
	var out strings.Builder
	out.Grow(len(b.SummaryMarkdown) + 512)
	scope := b.Target.DisplayName()
	if b.Target.Kind == "namespace" {
		scope = "namespace/" + b.Target.Name
	}
	r := b.RedactionSummary
	// One-line scannable handover header (target, context, UTC timestamp, redactions).
	out.WriteString(fmt.Sprintf("**Kubix Incident Bundle** · `%s` · ctx `%s` · `%s` · `%d redacted`\n",
		InlineCapture(scope), InlineCapture(b.Context), b.GeneratedAt.UTC().Format(time.RFC3339), r.Total()))
	top := b.topFindings
	if !b.hasTopFindings {
		parsed := parseJSONObservations(b.Investigation)
		top = topFindingsLineParsed(b.Investigation, parsed, isHealthyCaptureParsed(b.Investigation, parsed))
	}
	if top != "" {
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

func topFindingsLineParsed(inv *core.Investigation, parsed []parsedObservation, healthy bool) string {
	if inv == nil {
		return ""
	}
	if healthy {
		return "No active failure observed at capture time"
	}
	highlights := make([]string, 0, 3)
	for idx, o := range inv.Observations {
		if o.Format != "json" || (o.State != "captured" && o.State != "sampled") {
			continue
		}
		if idx >= len(parsed) || !parsed[idx].ok {
			continue
		}
		root := parsed[idx].root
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
	parsed := parseJSONObservations(inv)
	return deterministicSummaryParsed(inv, parsed, isHealthyCaptureParsed(inv, parsed))
}

func deterministicSummaryParsed(inv *core.Investigation, parsed []parsedObservation, healthy bool) string {
	if inv == nil {
		return "No captured evidence."
	}
	citationIDByPointer := make(map[obsPointerKey]string, len(inv.Citations))
	for _, c := range inv.Citations {
		if c.JSONPointer != "" {
			key := obsPointerKey{c.ObservationID, c.JSONPointer}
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
		id, ok := citationIDByPointer[obsPointerKey{obsID, pointer}]
		if !ok {
			return "", ""
		}
		value, found := core.ResolveJSONPointer(root, pointer)
		if !found {
			return "", ""
		}
		return InlineCapture(fmt.Sprint(value)), " [" + id + "]"
	}

	facts, owners, events := make([]string, 0, 8), make([]string, 0, 2), make([]string, 0, 2)
	for idx, o := range inv.Observations {
		if o.State != "captured" && o.State != "sampled" {
			continue
		}
		if o.Format != "json" {
			continue
		}
		if idx >= len(parsed) || !parsed[idx].ok {
			continue
		}
		root := parsed[idx].root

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
			if conds := jsonSliceField(root, "details", "conditions"); len(conds) > 0 {
				for n := 0; n < min(len(conds), 5); n++ {
					cm, _ := conds[n].(map[string]any)
					if cm == nil {
						continue
					}
					if cm["type"] == "PodScheduled" && cm["status"] == "False" {
						reason, rc := find(o.ID, root, condReasonPtrs[n])
						msg, mc := find(o.ID, root, condMsgPtrs[n])
						if rc != "" || mc != "" {
							facts = append(facts, "Scheduling blocked ("+reason+"): "+msg+rc+mc)
						}
					}
				}
			}
			if containers := jsonSliceField(root, "details", "containers"); len(containers) > 0 {
				for n := 0; n < min(len(containers), 8); n++ {
					cm, _ := containers[n].(map[string]any)
					prefix := containerPrefixes[n]
					var name, cKind any
					if cm != nil {
						name = cm["name"]
						cKind = cm["kind"]
					}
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
			if conds := jsonSliceField(root, "details", "conditions"); len(conds) > 0 {
				for n := 0; n < min(len(conds), 5); n++ {
					cStatus, _ := core.ResolveJSONPointer(root, condStatusPtrs[n])
					cType, _ := core.ResolveJSONPointer(root, condTypePtrs[n])
					if fmt.Sprint(cStatus) == "False" || fmt.Sprint(cType) == "Failed" || fmt.Sprint(cType) == "ReplicaFailure" {
						reason, rc := find(o.ID, root, condReasonPtrs[n])
						msg, mc := find(o.ID, root, condMsgPtrs[n])
						if rc != "" && reason != "" {
							facts = append(facts, fmt.Sprintf("Condition %s (%s): %s.%s%s", InlineCapture(fmt.Sprint(cType)), reason, msg, rc, mc))
						}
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
			if findingsList := jsonSliceField(root, "findings"); len(findingsList) > 0 {
				for n := 0; n < min(len(findingsList), 5); n++ {
					finding, fc := find(o.ID, root, findingPtrs[n])
					if fc != "" {
						facts = append(facts, finding+"."+fc)
					}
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
			if conds := jsonSliceField(root, "details", "conditions"); len(conds) > 0 {
				for n := 0; n < min(len(conds), 5); n++ {
					cm, _ := conds[n].(map[string]any)
					if cm == nil {
						continue
					}
					ct, _ := cm["type"].(string)
					cs, _ := cm["status"].(string)
					if (ct == "MemoryPressure" || ct == "DiskPressure" || ct == "PIDPressure" || ct == "NetworkUnavailable") && cs == "True" {
						reason, rc := find(o.ID, root, condReasonPtrs[n])
						facts = append(facts, fmt.Sprintf("Node condition `%s=True` (%s).%s", ct, reason, rc))
					}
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

	var out strings.Builder
	out.Grow(1024)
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

func jsonSliceField(root any, keys ...string) []any {
	cur := root
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	s, _ := cur.([]any)
	return s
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
	return isHealthyCaptureParsed(inv, parseJSONObservations(inv))
}

func jsonRefEquals(rootMap map[string]any, target core.ResourceRef) bool {
	refMap, ok := rootMap["ref"].(map[string]any)
	if !ok {
		return false
	}
	kind, _ := refMap["kind"].(string)
	ns, _ := refMap["namespace"].(string)
	name, _ := refMap["name"].(string)
	uid, _ := refMap["uid"].(string)
	return kind == target.Kind && ns == target.Namespace && name == target.Name && uid == target.UID
}

func isHealthyCaptureParsed(inv *core.Investigation, parsed []parsedObservation) bool {
	if inv == nil {
		return false
	}
	if inv.Kind == "namespace" {
		return false
	}
	targetHealthy := false
	for idx, o := range inv.Observations {
		if o.Format == "log" && (o.State == "captured" || o.State == "sampled") && diagnosticLogLine.MatchString(o.Payload) {
			return false
		}
		if o.Source == "kubernetes/events" && o.Format == "json" && (o.State == "captured" || o.State == "sampled") {
			if idx < len(parsed) && parsed[idx].ok {
				if rootMap, ok := parsed[idx].root.(map[string]any); ok {
					if evs, ok := rootMap["events"].([]any); ok {
						for _, raw := range evs {
							if em, ok := raw.(map[string]any); ok {
								if status, _ := em["status"].(string); strings.EqualFold(status, "Warning") {
									return false
								}
							}
						}
					}
				}
			}
		}
		if o.Format != "json" || o.State != "captured" {
			continue
		}
		if idx >= len(parsed) || !parsed[idx].ok {
			continue
		}
		rootMap, ok := parsed[idx].root.(map[string]any)
		if !ok {
			continue
		}
		switch {
		case o.Source == "kubernetes/pods" && inv.Target.Kind == "pods":
			if !jsonRefEquals(rootMap, inv.Target) {
				continue
			}
			if status, _ := rootMap["status"].(string); status != "Running" {
				return false
			}
			details, _ := rootMap["details"].(map[string]any)
			cs, ok := details["containers"].([]any)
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
			if !jsonRefEquals(rootMap, inv.Target) {
				continue
			}
			status, _ := rootMap["status"].(string)
			if status == "Available" || status == "Ready" || status == "Complete" {
				targetHealthy = true
			} else {
				return false
			}

		case o.Source == "kubix/routing-analysis" && inv.Target.Kind == "services":
			if h, ok := rootMap["healthy"].(bool); ok {
				if !h {
					return false
				}
				targetHealthy = true
			}

		case o.Source == "kubernetes/nodes" && inv.Target.Kind == "nodes":
			if !jsonRefEquals(rootMap, inv.Target) {
				continue
			}
			status, _ := rootMap["status"].(string)
			details, _ := rootMap["details"].(map[string]any)
			if status != "Ready" || details["unschedulable"] == true {
				return false
			}
			if conds, ok := details["conditions"].([]any); ok {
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
	p := Prose(value, 400)
	if strings.IndexByte(p, '`') >= 0 {
		return strings.ReplaceAll(p, "`", "'")
	}
	return p
}

// Prose redacts and strips terminal controls first, decodes HTML entities
// once (re-redacting any entity-encoded controls or secrets), and neutralizes
// brackets/ampersands so untrusted text cannot forge clickable [E#] citations.
func Prose(value string, maxChars int) string {
	if strings.IndexByte(value, '&') >= 0 {
		value = redact.Text(value, -1)
		value = html.UnescapeString(value)
	}
	value = redact.Text(value, maxChars)
	if strings.ContainsAny(value, "&[]") {
		value = proseReplacer.Replace(value)
	}
	if strings.IndexByte(value, '\n') >= 0 {
		value = strings.ReplaceAll(value, "\n", " ")
	}
	return value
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
