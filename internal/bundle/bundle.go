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
	focusedGeneralJSONSpecs = buildFocusedGeneralJSONSpecs()
	focusedPodJSONSpecs     = buildFocusedPodJSONSpecs()
	focusedJSONSpecs        = focusedPodJSONSpecs
	findingPtrs             = [5]string{"/findings/0", "/findings/1", "/findings/2", "/findings/3", "/findings/4"}
	condTypePtrs            = [5]string{"/details/conditions/0/type", "/details/conditions/1/type", "/details/conditions/2/type", "/details/conditions/3/type", "/details/conditions/4/type"}
	condStatusPtrs          = [5]string{"/details/conditions/0/status", "/details/conditions/1/status", "/details/conditions/2/status", "/details/conditions/3/status", "/details/conditions/4/status"}
	condReasonPtrs          = [5]string{"/details/conditions/0/reason", "/details/conditions/1/reason", "/details/conditions/2/reason", "/details/conditions/3/reason", "/details/conditions/4/reason"}
	condMsgPtrs             = [5]string{"/details/conditions/0/message", "/details/conditions/1/message", "/details/conditions/2/message", "/details/conditions/3/message", "/details/conditions/4/message"}
	containerPrefixes       = [8]string{
		"/details/containers/0/", "/details/containers/1/", "/details/containers/2/", "/details/containers/3/",
		"/details/containers/4/", "/details/containers/5/", "/details/containers/6/", "/details/containers/7/",
	}
	childPodStatusPtrs  = [4]string{"/pods/0/status", "/pods/1/status", "/pods/2/status", "/pods/3/status"}
	childPodSummaryPtrs = [4]string{"/pods/0/summary", "/pods/1/summary", "/pods/2/summary", "/pods/3/summary"}
)

func buildPointerSpecs(paths []string) []core.PointerCitationSpec {
	specs := make([]core.PointerCitationSpec, len(paths))
	for i, path := range paths {
		label := strings.ReplaceAll(path[strings.LastIndex(path, "/")+1:], "_", " ")
		specs[i] = core.PointerCitationSpec{Pointer: path, LabelSuffix: " · " + label}
	}
	return specs
}

func buildFocusedGeneralJSONSpecs() []core.PointerCitationSpec {
	paths := make([]string, 0, 56)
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
		"/endpoint_count",
		"/ready_count",
		"/warning_count",
		"/total_endpoints",
		"/raw_ready_unset",
		"/conflicting_duplicate_endpoints",
		"/matched_pods",
		"/ready_pods",
		"/unhealthy_count",
		"/degraded_count",
		"/fetched_count",
		"/retained_count",
		"/omitted_count",
		"/count",
	)
	for n := range 5 {
		paths = append(paths, fmt.Sprintf("/events/%d/summary", n))
	}
	for n := range 5 {
		paths = append(paths, fmt.Sprintf("/findings/%d", n))
	}
	for n := range 5 {
		paths = append(paths, fmt.Sprintf("/details/conditions/%d/status", n))
		paths = append(paths, fmt.Sprintf("/details/conditions/%d/reason", n))
		paths = append(paths, fmt.Sprintf("/details/conditions/%d/message", n))
	}
	return buildPointerSpecs(paths)
}

func buildFocusedPodJSONSpecs() []core.PointerCitationSpec {
	paths := make([]string, 0, 80)
	paths = append(paths, "/matched_count", "/details/container_status")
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
	for n := range 4 {
		paths = append(paths, childPodStatusPtrs[n], childPodSummaryPtrs[n])
	}
	combined := make([]core.PointerCitationSpec, 0, len(focusedGeneralJSONSpecs)+len(paths))
	combined = append(combined, focusedGeneralJSONSpecs...)
	combined = append(combined, buildPointerSpecs(paths)...)
	return combined
}

type parsedObservation struct {
	root any
	gap  string
}

func parseJSONObservations(inv *core.Investigation) []parsedObservation {
	if inv == nil || len(inv.Observations) == 0 {
		return nil
	}
	parsed := make([]parsedObservation, len(inv.Observations))
	for idx, o := range inv.Observations {
		parsed[idx].root, parsed[idx].gap = o.RetainedEvidence()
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
			if idx >= len(parsed) || parsed[idx].root == nil {
				continue
			}
			root := parsed[idx].root
			specs := focusedGeneralJSONSpecs
			if o.Source == "kubernetes/pods" {
				specs = focusedPodJSONSpecs
			}
			if len(existingPtrs) > 0 {
				filteredSpecs = filteredSpecs[:0]
				for _, s := range specs {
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
	assessment := assessCaptureParsed(cloned, parsed)
	summary := deterministicSummaryParsed(cloned, parsed, assessment)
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
		topFindings:          topFindingsLineParsed(cloned, parsed, assessment),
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
	// One-line scannable handover header (target, context, UTC timestamp, redactions separate from sanitization).
	sanitization := ""
	if r.ControlsStripped > 0 {
		sanitization += fmt.Sprintf(" · `%d controls stripped`", r.ControlsStripped)
	}
	if r.Truncations > 0 {
		sanitization += fmt.Sprintf(" · `%d truncated`", r.Truncations)
	}
	out.WriteString(fmt.Sprintf("**Kubix Incident Bundle** · `%s` · ctx `%s` · `%s` · `%d redacted`%s\n",
		InlineCapture(scope), InlineCapture(b.Context), b.GeneratedAt.UTC().Format(time.RFC3339), r.RedactedTotal(), sanitization))
	top := b.topFindings
	if !b.hasTopFindings {
		parsed := parseJSONObservations(b.Investigation)
		top = topFindingsLineParsed(b.Investigation, parsed, assessCaptureParsed(b.Investigation, parsed))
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

	out.WriteString(fmt.Sprintf("\n---\n*Redactions: %d (%d secret(s) scrubbed, %d sensitive key(s) redacted) · Sanitization: %d (%d terminal control(s) stripped, %d truncation(s)). Strictly read-only (zero Secret objects read). Best-effort redaction—review before sharing externally.*\n",
		r.RedactedTotal(), r.SecretsRedacted, r.SensitiveKeysRedacted, r.SanitizedTotal(), r.ControlsStripped, r.Truncations))
	return out.String()
}

func topFindingsLineParsed(inv *core.Investigation, parsed []parsedObservation, assessment CaptureAssessment) string {
	if inv == nil {
		return ""
	}
	if assessment.Healthy {
		return "No active failure observed at capture time"
	}
	highlights := make([]string, 0, 3)
	for idx, o := range inv.Observations {
		if o.Format != "json" || (o.State != "captured" && o.State != "sampled") {
			continue
		}
		if idx >= len(parsed) || parsed[idx].root == nil {
			continue
		}
		root := parsed[idx].root
		switch {
		case inv.Kind == "namespace" && o.Source == "kubernetes/pods":
			if cnt, ok := core.ResolveJSONPointer(root, "/unhealthy_count"); ok {
				highlights = append(highlights, InlineCapture(fmt.Sprint(cnt))+" unhealthy Pod(s)")
			}
		case inv.Kind == "namespace" && o.Source == "kubernetes/deployments":
			if cnt, ok := core.ResolveJSONPointer(root, "/degraded_count"); ok {
				highlights = append(highlights, InlineCapture(fmt.Sprint(cnt))+" degraded Deployment(s)")
			}
		case inv.Kind == "namespace" && o.Source == "kubernetes/services":
			if tr, ok := core.ResolveJSONPointer(root, "/truncated"); ok && fmt.Sprint(tr) == "true" {
				retained, rok := core.ResolveJSONPointer(root, "/retained_count")
				fetched, fok := core.ResolveJSONPointer(root, "/fetched_count")
				if rok && fok {
					highlights = append(highlights, fmt.Sprintf("Services truncated (%s/%s retained)", InlineCapture(fmt.Sprint(retained)), InlineCapture(fmt.Sprint(fetched))))
				} else {
					highlights = append(highlights, "Services truncated")
				}
			}
		case o.Source == "kubernetes/pods" && o.Ref.Kind == "pods" && o.Ref == inv.Target:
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
		}
		if len(highlights) >= 3 {
			break
		}
	}
	if assessment.ChildPodsUnhealthy > 0 && len(highlights) < 3 {
		highlights = append(highlights, fmt.Sprintf("%d unhealthy/restarting child Pod(s)", assessment.ChildPodsUnhealthy))
	} else if assessment.ChildPodRestartsFound && len(highlights) < 3 {
		highlights = append(highlights, "sampled child Pod restarts observed")
	}
	if assessment.Identity == IdentityReplaced && len(highlights) < 3 {
		highlights = append(highlights, "replaced during collection")
	} else if assessment.Identity == IdentityUnavailable && len(highlights) < 3 {
		highlights = append(highlights, "final identity verification unavailable")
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
	return deterministicSummaryParsed(inv, parsed, assessCaptureParsed(inv, parsed))
}

func deterministicSummaryParsed(inv *core.Investigation, parsed []parsedObservation, assessment CaptureAssessment) string {
	if inv == nil {
		return "No captured evidence."
	}
	healthy := assessment.Healthy
	citationIDByPointer := make(map[obsPointerKey]string, len(inv.Citations))
	obsCitationID := make(map[string]string, len(inv.Observations))
	for _, c := range inv.Citations {
		if c.JSONPointer != "" {
			key := obsPointerKey{c.ObservationID, c.JSONPointer}
			if _, exists := citationIDByPointer[key]; !exists {
				citationIDByPointer[key] = c.ID
			}
		} else if c.LineStart == 0 {
			if _, exists := obsCitationID[c.ObservationID]; !exists {
				obsCitationID[c.ObservationID] = c.ID
			}
		}
	}
	obsByID := make(map[string]int, len(inv.Observations))
	for idx := range inv.Observations {
		obsByID[inv.Observations[idx].ID] = idx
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
	var deferredCompletions []string
	for idx, o := range inv.Observations {
		if o.State != "captured" && o.State != "sampled" {
			continue
		}
		if o.Format != "json" {
			continue
		}
		if idx >= len(parsed) || parsed[idx].root == nil {
			continue
		}
		root := parsed[idx].root

		switch {
		case inv.Kind == "namespace" && o.Source == "kubernetes/pods":
			if cnt, cc := find(o.ID, root, "/unhealthy_count"); cc != "" {
				facts = append(facts, "Namespace Pods sample found **"+cnt+"** unhealthy/restarting Pod(s)."+cc)
			}

		case inv.Kind == "namespace" && o.Source == "kubernetes/deployments":
			if cnt, cc := find(o.ID, root, "/degraded_count"); cc != "" {
				facts = append(facts, "Namespace Deployments sample found **"+cnt+"** degraded/progressing Deployment(s)."+cc)
			}

		case inv.Kind == "namespace" && o.Source == "kubernetes/services":
			retained, rc := find(o.ID, root, "/retained_count")
			fetched, fc := find(o.ID, root, "/fetched_count")
			omitted, oc := find(o.ID, root, "/omitted_count")
			more, _ := core.ResolveJSONPointer(root, "/more_pages")
			if rc != "" && fc != "" {
				line := fmt.Sprintf("Namespace Services sample retained **%s**%s of **%s**%s fetched Service(s)", retained, rc, fetched, fc)
				if oc != "" && omitted != "0" {
					line += fmt.Sprintf(" (%s omitted by cap%s; truncated)", omitted, oc)
				} else if more == true {
					line += " (truncated; additional API results were not inspected)"
				}
				facts = append(facts, line+".")
			}

		case o.Source == "kubernetes/events":
			if parsed[idx].gap != "" {
				if count, cited := find(o.ID, root, "/warning_count"); cited != "" && count != "0" {
					events = append(events, Prose(o.Title, 200)+" sample contained **"+count+"** Warning event(s)."+cited)
				}
			}
			if summary, cited := find(o.ID, root, "/events/0/summary"); cited != "" {
				events = append(events, "A related event reports: "+summary+"."+cited)
			}

		case o.Source == "kubernetes/pods" && o.Ref.Kind == "pods" && o.Ref == inv.Target:
			status, cited := find(o.ID, root, "/status")
			if cited != "" {
				facts = append(facts, "At capture, pod `"+InlineCapture(o.Ref.Name)+"` was **"+status+"**."+cited)
			}
			totals := assessment.PodContainers
			countID := citationIDByPointer[obsPointerKey{o.ID, "/details/container_status"}]
			showTotals := o.ID == assessment.TargetStatusObsID && countID != "" && totals.Expected > 0 &&
				(totals.Expected > 1 || !totals.Complete() || o.State == "sampled")
			if showTotals {
				line := fmt.Sprintf("Status available for %d/%d containers", totals.Reported, totals.Expected)
				if totals.Reported > 0 {
					line += fmt.Sprintf(", with %d restarts reported", totals.Restarts)
				}
				if totals.RegularReported > 0 && status != "Succeeded" {
					line += fmt.Sprintf(". %d/%d reporting regular containers were ready", totals.RegularReady, totals.RegularReported)
				}
				if initReported := totals.Reported - totals.RegularReported; initReported > 0 {
					line += fmt.Sprintf(". %d/%d reporting init containers were ready or completed", totals.InitReadyOrCompleted, initReported)
				}
				facts = append(facts, line+". ["+countID+"]")
			}
			obsCit := ""
			for _, c := range inv.Citations {
				if c.ObservationID == o.ID && c.JSONPointer == "" && c.LineStart == 0 {
					obsCit = " [" + c.ID + "]"
					break
				}
			}
			condField := func(cm map[string]any, n int, ptrs [5]string, field string) (string, string) {
				if n < len(ptrs) {
					if v, c := find(o.ID, root, ptrs[n]); c != "" {
						return v, c
					}
				}
				raw, ok := cm[field]
				if !ok || raw == nil {
					return "", ""
				}
				s := InlineCapture(fmt.Sprint(raw))
				if s == "" {
					return "", ""
				}
				return s, obsCit
			}
			// Surface unschedulable or pod-level readiness conditions across all projected conditions.
			readyCondSeen := false
			if conds := jsonSliceField(root, "details", "conditions"); len(conds) > 0 {
				for n, rawCond := range conds {
					cm, _ := rawCond.(map[string]any)
					if cm == nil {
						continue
					}
					if cm["type"] == "PodScheduled" && cm["status"] == "False" {
						reason, rc := condField(cm, n, condReasonPtrs, "reason")
						msg, mc := condField(cm, n, condMsgPtrs, "message")
						if mc == rc {
							mc = ""
						}
						if rc != "" || mc != "" {
							facts = append(facts, "Scheduling blocked ("+reason+"): "+msg+rc+mc)
						}
					}
					if cm["type"] == "Ready" {
						readyCondSeen = true
						cStatus, sc := condField(cm, n, condStatusPtrs, "status")
						switch fmt.Sprint(cm["status"]) {
						case "True":
							if status == "Running" && sc != "" {
								facts = append(facts, "Pod condition `Ready=True`."+sc)
							}
						case "False", "Unknown":
							if status == "Running" {
								reason, rc := condField(cm, n, condReasonPtrs, "reason")
								msg, mc := condField(cm, n, condMsgPtrs, "message")
								if rc == sc {
									rc = ""
								}
								if mc == sc || mc == rc {
									mc = ""
								}
								line := "Pod condition `Ready=" + cStatus + "`" + sc
								if reason != "" {
									line += " (" + reason + ")" + rc
								}
								if msg != "" {
									line += ": " + msg + mc
								}
								facts = append(facts, line+".")
							}
						}
					}
				}
			}
			if status == "Running" && !readyCondSeen {
				facts = append(facts, "Pod condition `Ready` was not reported in the captured snapshot; Pod readiness is unknown.")
			}
			if containers := jsonSliceField(root, "details", "containers"); len(containers) > 0 {
				var failures, other, completed []string
				for n := range min(len(containers), len(containerPrefixes)) {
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
					if reasonCitation == "" && exitCitation == "" && wrc == "" && (rc == "" || (showTotals && restarts == "0")) {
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
					if waitReason != "" || (reason != "" && reason != "Completed") || (exit != "" && exit != "0") {
						failures = append(failures, text+".")
					} else if exit == "0" && restarts == "0" {
						completed = append(completed, text+".")
					} else {
						other = append(other, text+".")
					}
				}
				// Routine completions share the container limit but yield to
				// diagnostics from other sources, including Node state and logs.
				const maxContainerFacts = 4
				diagnostics := append(failures, other...)
				n := min(len(diagnostics), maxContainerFacts)
				facts = append(facts, diagnostics[:n]...)
				deferredCompletions = append(deferredCompletions, completed[:min(len(completed), maxContainerFacts-n)]...)
			}

		case o.Source == "kubernetes/pods" && inv.Target.Kind != "pods" && inv.Target.Kind != "nodes" && inv.Target.Kind != "namespace":
			var countFact string
			if count, cited := find(o.ID, root, "/unhealthy_count"); cited != "" && count != "0" {
				countFact = count + " unhealthy/restarting sampled child Pod(s)" + cited
			}
			if countFact == "" && !assessment.ChildPodRestartsFound && assessment.ChildPodsUnhealthy == 0 {
				continue
			}
			pods := jsonSliceField(root, "pods")
			for n, raw := range pods[:min(len(pods), 2)] {
				pm, _ := raw.(map[string]any)
				details, _ := pm["details"].(map[string]any)
				if !sampledPodHasSignal(pm, core.PodContainerTotals(details)) {
					continue
				}
				status, sc := find(o.ID, root, childPodStatusPtrs[n])
				summary, sumc := find(o.ID, root, childPodSummaryPtrs[n])
				if sc == "" && sumc == "" {
					continue
				}
				ref, _ := pm["ref"].(map[string]any)
				name, _ := ref["name"].(string)
				line := "Sampled child Pod `" + InlineCapture(name) + "` was **" + status + "**"
				if summary != "" {
					line += " (" + summary + ")"
				}
				line += "." + sc + sumc
				if countFact != "" {
					line += " (" + countFact + ")"
					countFact = ""
				}
				facts = append(facts, line)
			}
			if countFact != "" {
				facts = append(facts, countFact+".")
			}

		case o.Source == "kubernetes/pods" && inv.Target.Kind == "nodes":
			if cnt, cc := find(o.ID, root, "/count"); cc != "" && cnt != "0" {
				facts = append(facts, "Bounded Node Pod sample found **"+cnt+"** non-Running Pod(s)."+cc)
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
				obsCit := ""
				for _, c := range inv.Citations {
					if c.ObservationID == o.ID && c.JSONPointer == "" && c.LineStart == 0 {
						obsCit = " [" + c.ID + "]"
						break
					}
				}
				for n, rawCond := range conds {
					cm, _ := rawCond.(map[string]any)
					if cm == nil {
						continue
					}
					cStatus := fmt.Sprint(cm["status"])
					cType := fmt.Sprint(cm["type"])
					if cStatus == "False" || cType == "Failed" || cType == "ReplicaFailure" {
						var reason, rc, msg, mc string
						if n < len(condReasonPtrs) {
							reason, rc = find(o.ID, root, condReasonPtrs[n])
							msg, mc = find(o.ID, root, condMsgPtrs[n])
						} else {
							if rawR, ok := cm["reason"]; ok && rawR != nil {
								reason = InlineCapture(fmt.Sprint(rawR))
								if reason != "" {
									rc = obsCit
								}
							}
							if rawM, ok := cm["message"]; ok && rawM != nil {
								msg = InlineCapture(fmt.Sprint(rawM))
							}
						}
						if rc != "" && reason != "" {
							facts = append(facts, fmt.Sprintf("Condition %s (%s): %s.%s%s", InlineCapture(cType), reason, msg, rc, mc))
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
			esCovVal, _ := core.ResolveJSONPointer(root, "/endpointslices_coverage")
			podsCovVal, _ := core.ResolveJSONPointer(root, "/pods_coverage")
			esCov, podsCov := fmt.Sprint(esCovVal), fmt.Sprint(podsCovVal)
			esScope, podsScope := "", ""
			if esCov == "sampled" {
				esScope = " (bounded sample)"
			}
			if podsCov == "sampled" {
				podsScope = " (bounded sample)"
			}
			// Prefer the captured count over its copy in the derived analysis.
			// Older and synthetic analyses may not link their source pages.
			count := func(kind, pointer, legacy string) (string, string) {
				if _, applicable := core.ResolveJSONPointer(root, legacy); !applicable {
					return "", ""
				}
				id, linked := core.ResolveJSONPointer(root, "/source_observations/"+kind)
				if !linked {
					return find(o.ID, root, legacy)
				}
				sourceID, _ := id.(string)
				i, ok := obsByID[sourceID]
				if ok && inv.Observations[i].Source == "kubernetes/"+kind {
					return find(sourceID, parsed[i].root, pointer)
				}
				return "", ""
			}
			readyEP, rec := count("endpointslices", "/ready_endpoints", "/ready_endpoints")
			totalEP, tec := count("endpointslices", "/endpoint_count", "/total_endpoints")
			unsetEP, uec := count("endpointslices", "/raw_ready_unset", "/raw_ready_unset")
			matched, mc := count("pods", "/matched_count", "/matched_pods")
			readyPods, rpc := count("pods", "/ready_count", "/ready_pods")
			if rec != "" && tec != "" {
				line := fmt.Sprintf("EndpointSlices%s report %s/%s effectively ready distinct endpoint(s)%s%s", esScope, readyEP, totalEP, rec, tec)
				if uec != "" && unsetEP != "0" {
					line += fmt.Sprintf(" (including %s with unset raw ready condition%s)", unsetEP, uec)
				}
				if mc != "" {
					line += fmt.Sprintf(" across %s selector-matched Pod(s)%s%s", matched, podsScope, mc)
					if rpc != "" {
						line += fmt.Sprintf(" (%s Ready%s)", readyPods, rpc)
					}
				}
				facts = append(facts, line+".")
			} else if mc != "" {
				line := fmt.Sprintf("Selector-matched Pods%s: %s matched%s", podsScope, matched, mc)
				if rpc != "" {
					line += fmt.Sprintf(", %s Ready%s", readyPods, rpc)
				}
				facts = append(facts, line+".")
			}
			if esCov == "unavailable" {
				facts = append(facts, "EndpointSlices were unavailable; endpoint readiness and counts are unknown.")
			} else if esCov == "inapplicable" {
				if extVal, ok := core.ResolveJSONPointer(root, "/external_name"); ok && strings.TrimSpace(fmt.Sprint(extVal)) != "" {
					facts = append(facts, "ExternalName Service targets `"+InlineCapture(fmt.Sprint(extVal))+"`; EndpointSlices do not apply (live DNS resolution is not tested).")
				} else {
					facts = append(facts, "EndpointSlices do not apply to this ExternalName Service.")
				}
			}
			if podsCov == "unavailable" {
				facts = append(facts, "Selector-matched Pods were unavailable; Pod readiness and port declarations are unknown.")
			} else if podsCov == "inapplicable" {
				facts = append(facts, "Service has no Pod selector; selector-based Pod matching does not apply.")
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
				obsCit := ""
				for _, c := range inv.Citations {
					if c.ObservationID == o.ID && c.JSONPointer == "" && c.LineStart == 0 {
						obsCit = " [" + c.ID + "]"
						break
					}
				}
				for n, rawCond := range conds {
					cm, _ := rawCond.(map[string]any)
					if cm == nil {
						continue
					}
					ct, _ := cm["type"].(string)
					cs, _ := cm["status"].(string)
					if (ct == "MemoryPressure" || ct == "DiskPressure" || ct == "PIDPressure" || ct == "NetworkUnavailable") && cs == "True" {
						var reason, rc string
						if n < len(condReasonPtrs) {
							reason, rc = find(o.ID, root, condReasonPtrs[n])
						}
						if rc == "" {
							if rawR, ok := cm["reason"]; ok && rawR != nil {
								reason = InlineCapture(fmt.Sprint(rawR))
							}
							rc = obsCit
						}
						facts = append(facts, fmt.Sprintf("Node condition `%s=True` (%s).%s", ct, reason, rc))
					}
				}
			}

		case o.Ref.Kind == "replicasets" || o.Ref.Kind == "deployments" || o.Ref.Kind == "statefulsets" || o.Ref.Kind == "daemonsets" || o.Ref.Kind == "jobs" || o.Ref.Kind == "cronjobs":
			summary, cited := find(o.ID, root, "/summary")
			if cited != "" {
				owners = append(owners, "Captured owning "+singularKind(o.Ref.Kind)+" `"+InlineCapture(o.Ref.Name)+"`: "+summary+"."+cited)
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
		i, ok := obsByID[c.ObservationID]
		if !ok || parsed[i].root == nil {
			continue
		}
		o := &inv.Observations[i]
		if o.Format != "log" || o.Payload == "" || (o.State != "captured" && o.State != "sampled") {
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
	facts = append(facts, deferredCompletions...)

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
		if line := positiveHealthSentence(inv, assessment, citationIDByPointer, obsCitationID); line != "" {
			out.WriteString("- " + line + "\n")
		}
	}
	if identityNote := identityLimitationSentence(inv, assessment, obsCitationID); identityNote != "" {
		out.WriteString("- " + identityNote + "\n")
	}
	out.WriteString(gapsSectionParsed(inv, parsed))
	if assessment.PreviousLogsUnavailable {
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

// IdentityState summarizes the final identity verification read of an investigation.
type IdentityState string

const (
	IdentityUnknown     IdentityState = ""
	IdentityVerified    IdentityState = "verified"
	IdentityRVChanged   IdentityState = "rv_changed"
	IdentityReplaced    IdentityState = "replaced"
	IdentityUnavailable IdentityState = "unavailable"
)

// CaptureAssessment summarizes observed health, child signals, coverage, and
// final identity verification across an Investigation.
type CaptureAssessment struct {
	Healthy                  bool
	TargetStatus             string
	TargetStatusObsID        string
	TargetReadyCondPtr       string
	TargetReadyCondStatus    string
	PodContainers            core.ContainerTotals
	eventSources             []string
	WarningEventsFound       bool
	CurrentLogsSampled       bool
	PreviousLogsSampled      bool
	AnyLogsSampled           bool
	PreviousLogsUnavailable  bool
	LogErrorsFound           bool
	DiscardedLogs            bool
	childPodsSource          string
	ChildPodsUnhealthy       int
	ChildPodRestartsFound    bool
	NodeNonRunningPods       int
	Identity                 IdentityState
	IdentityObsID            string
	IdentityChangedWithError bool
	ExpectedUID              string
	ObservedUID              string
	InitialRV                string
	FinalRV                  string
}

// AssessCapture evaluates observed health, coverage, and identity verification
// across all observations in inv.
func AssessCapture(inv *core.Investigation) CaptureAssessment {
	if inv == nil {
		return CaptureAssessment{}
	}
	return assessCaptureParsed(inv, parseJSONObservations(inv))
}

// HealthyGuardReason returns kind-specific, observation-scoped wording (with
// citations) when assessment.Healthy is true, or empty string otherwise.
func HealthyGuardReason(inv *core.Investigation, assessment CaptureAssessment) string {
	if inv == nil || !assessment.Healthy {
		return ""
	}
	citationIDByPointer := make(map[obsPointerKey]string, len(inv.Citations))
	obsCitationID := make(map[string]string, len(inv.Observations))
	for _, c := range inv.Citations {
		if c.JSONPointer != "" {
			key := obsPointerKey{c.ObservationID, c.JSONPointer}
			if _, exists := citationIDByPointer[key]; !exists {
				citationIDByPointer[key] = c.ID
			}
		} else if c.LineStart == 0 {
			if _, exists := obsCitationID[c.ObservationID]; !exists {
				obsCitationID[c.ObservationID] = c.ID
			}
		}
	}
	sentence := positiveHealthSentence(inv, assessment, citationIDByPointer, obsCitationID)
	if sentence == "" {
		return ""
	}
	return sentence + " Showing captured observations without speculative explanations."
}

func positiveHealthSentence(inv *core.Investigation, a CaptureAssessment, citationIDByPointer map[obsPointerKey]string, obsCitationID map[string]string) string {
	if inv == nil || !a.Healthy {
		return ""
	}
	citePtr := func(obsID, ptr string) string {
		if obsID == "" || ptr == "" {
			return ""
		}
		if id, ok := citationIDByPointer[obsPointerKey{obsID, ptr}]; ok {
			return " [" + id + "]"
		}
		return ""
	}
	citeObs := func(obsID string) string {
		if obsID == "" {
			return ""
		}
		if id, ok := obsCitationID[obsID]; ok {
			return " [" + id + "]"
		}
		return ""
	}
	statusCit := citePtr(a.TargetStatusObsID, "/status")
	if statusCit == "" {
		statusCit = citeObs(a.TargetStatusObsID)
	}
	readyCit := citePtr(a.TargetStatusObsID, a.TargetReadyCondPtr)
	var eventCits string
	for _, id := range a.eventSources {
		cit := citePtr(id, "/warning_count")
		if cit == "" {
			cit = citeObs(id)
		}
		eventCits += cit
	}
	childCit := citePtr(a.childPodsSource, "/unhealthy_count")
	if inv.Target.Kind == "nodes" {
		childCit = citePtr(a.childPodsSource, "/count")
	}
	if childCit == "" {
		childCit = citeObs(a.childPodsSource)
	}

	switch inv.Target.Kind {
	case "pods":
		countCit := citePtr(a.TargetStatusObsID, "/details/container_status")
		if countCit == "" {
			countCit = citeObs(a.TargetStatusObsID)
		}
		parts := []string{"captured Pod snapshot (Running, Ready=True, zero container restarts)" + statusCit + readyCit + countCit}
		if eventCits != "" {
			parts = append(parts, "0 Warning events in sampled events"+eventCits)
		}
		if a.CurrentLogsSampled || a.PreviousLogsSampled || a.AnyLogsSampled {
			parts = append(parts, "no failure markers in sampled logs")
		}
		return "No active failure was observed in the " + strings.Join(parts, ", ") + "."
	case "nodes":
		parts := []string{"Node `" + InlineCapture(inv.Target.Name) + "` was **Ready** with no scheduling disablement or node pressure conditions in the captured Node snapshot" + statusCit + readyCit}
		if eventCits != "" {
			parts = append(parts, "0 Warning events in sampled Node events"+eventCits)
		}
		if childCit != "" {
			parts = append(parts, "0 non-Running Pods in the bounded Node sample"+childCit)
		}
		return "No active failure was observed: " + strings.Join(parts, ", ") + "."
	case "jobs":
		parts := []string{"Job `" + InlineCapture(inv.Target.Name) + "` was observed **Complete** with 0 failed attempts at capture time" + statusCit}
		if childCit != "" {
			parts = append(parts, "0 unhealthy sampled child Pods"+childCit)
		}
		if eventCits != "" {
			parts = append(parts, "0 Warning events in sampled Job events"+eventCits)
		}
		return strings.Join(parts, ", ") + "."
	case "deployments", "statefulsets", "daemonsets":
		parts := []string{singularKind(inv.Target.Kind) + " `" + InlineCapture(inv.Target.Name) + "` was **" + InlineCapture(a.TargetStatus) + "** at capture time" + statusCit}
		if childCit != "" {
			parts = append(parts, "0 unhealthy or restarting sampled child Pods"+childCit)
		}
		if eventCits != "" {
			parts = append(parts, "0 Warning events in sampled events"+eventCits)
		}
		return "No active failure was observed: " + strings.Join(parts, ", ") + "."
	case "services":
		line := "No active routing issue was observed in the captured Service routing analysis" + statusCit
		if eventCits != "" {
			line += " or sampled events" + eventCits
		}
		return line + "; published EndpointSlice readiness reflects API state only and does not establish end-to-end network connectivity."
	default:
		return "No active failure was observed at capture time." + statusCit
	}
}

func identityLimitationSentence(inv *core.Investigation, a CaptureAssessment, obsCitationID map[string]string) string {
	if inv == nil {
		return ""
	}
	cit := ""
	if a.IdentityObsID != "" {
		if id, ok := obsCitationID[a.IdentityObsID]; ok {
			cit = " [" + id + "]"
		}
	}
	kind := singularKind(inv.Target.Kind)
	name := InlineCapture(inv.Target.Name)
	switch a.Identity {
	case IdentityReplaced:
		return fmt.Sprintf("Identity limitation: %s `%s` was replaced during collection (initial UID `%s`, final UID `%s`); captured observations and citations apply only to the initial object (`%s`), not its replacement.%s",
			kind, name, InlineCapture(a.ExpectedUID), InlineCapture(a.ObservedUID), InlineCapture(a.ExpectedUID), cit)
	case IdentityUnavailable:
		return fmt.Sprintf("Identity verification unavailable: final GET for %s `%s` failed, so whether the object remained unchanged after the initial capture could not be verified.%s",
			kind, name, cit)
	case IdentityRVChanged:
		if a.InitialRV != "" && a.FinalRV != "" && a.InitialRV != a.FinalRV {
			return fmt.Sprintf("Resource version changed during collection while UID `%s` remained unchanged (RV `%s` -> `%s`); initial observations remain preserved as captured.%s",
				InlineCapture(a.ExpectedUID), InlineCapture(a.InitialRV), InlineCapture(a.FinalRV), cit)
		}
		return fmt.Sprintf("Object state changed during collection while UID `%s` remained unchanged; initial observations remain preserved as captured.%s",
			InlineCapture(a.ExpectedUID), cit)
	default:
		return ""
	}
}

// IsHealthyCapture returns true when the captured target shows healthy status
// with zero active failures, restarts, warning events, error log lines,
// unhealthy sampled children, or replacement/unverified identity gaps.
func IsHealthyCapture(inv *core.Investigation) bool {
	if inv == nil {
		return false
	}
	return assessCaptureParsed(inv, parseJSONObservations(inv)).Healthy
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

func hasNonZeroTerminatedExit(stateAny any) bool {
	st, _ := stateAny.(map[string]any)
	if st == nil {
		return false
	}
	term, _ := st["terminated"].(map[string]any)
	if term == nil {
		return false
	}
	code, ok := term["exit_code"].(float64)
	return ok && code != 0
}

func sampledPodHasSignal(podMap map[string]any, totals core.ContainerTotals) bool {
	status, _ := podMap["status"].(string)
	if status != "" && status != "Running" && status != "Succeeded" {
		return true
	}
	details, _ := podMap["details"].(map[string]any)
	if totals.Restarts > 0 || (totals.Expected > 0 && !totals.Complete()) {
		return true
	}
	if status == "Succeeded" {
		cs, _ := details["containers"].([]any)
		for _, raw := range cs {
			cm, _ := raw.(map[string]any)
			if hasNonZeroTerminatedExit(cm["state"]) || hasNonZeroTerminatedExit(cm["last_state"]) {
				return true
			}
		}
		return false
	}
	if totals.Expected > 0 && !totals.AllReady() {
		return true
	}
	if conds, ok := details["conditions"].([]any); ok && len(conds) > 0 {
		condStatus := map[string]string{}
		for _, raw := range conds {
			cm, _ := raw.(map[string]any)
			if cm == nil {
				continue
			}
			ct, _ := cm["type"].(string)
			csVal, _ := cm["status"].(string)
			if ct != "" {
				condStatus[ct] = csVal
			}
		}
		if condStatus["Ready"] != "True" {
			return true
		}
		if gates, ok := details["readiness_gates"].([]any); ok {
			for _, rawGate := range gates {
				if gType, ok := rawGate.(string); ok && gType != "" {
					if condStatus[gType] != "True" {
						return true
					}
				}
			}
		}
	} else if gates, ok := details["readiness_gates"].([]any); ok && len(gates) > 0 {
		return true
	}
	return false
}

func isIdentityCheckObservation(o core.Observation) bool {
	return strings.HasSuffix(strings.ToLower(o.Title), "identity verification")
}

func assessCaptureParsed(inv *core.Investigation, parsed []parsedObservation) CaptureAssessment {
	var a CaptureAssessment
	if inv == nil || inv.Kind == "namespace" {
		return a
	}
	targetHealthy := false
	targetUnhealthy := false
	childUnhealthy := false

	for idx, o := range inv.Observations {
		// Check identity verification observations regardless of state.
		if isIdentityCheckObservation(o) || (o.State == "changed" && o.Format == "json" && o.Ref == inv.Target) {
			switch o.State {
			case "unavailable", "changed":
				var idPayload map[string]any
				_ = json.Unmarshal([]byte(o.Payload), &idPayload)
				expUID, _ := idPayload["expected_uid"].(string)
				obsUID, _ := idPayload["observed_uid"].(string)
				initRV, _ := idPayload["initial_resource_version"].(string)
				finalRV, _ := idPayload["final_resource_version"].(string)
				replacedFlag, _ := idPayload["replaced"].(bool)
				containerChanged, _ := idPayload["container_changed"].(bool)
				a.IdentityObsID = o.ID
				a.ExpectedUID, a.ObservedUID = expUID, obsUID
				switch {
				case o.State == "unavailable":
					a.Identity = IdentityUnavailable
					if expUID != "" && expUID == obsUID && idPayload["container_verified"] == false {
						// The final GET confirmed the Pod, but the logs cannot
						// be tied to a particular container instance.
						a.Identity = IdentityVerified
						a.DiscardedLogs = true
						if initRV != finalRV {
							a.Identity = IdentityRVChanged
							a.InitialRV, a.FinalRV = initRV, finalRV
						}
					}
				case replacedFlag || (expUID != "" && obsUID != "" && expUID != obsUID) ||
					strings.Contains(strings.ToLower(strings.Join(o.Errors, " ")), "replaced"):
					a.Identity = IdentityReplaced
				default:
					a.Identity = IdentityRVChanged
					a.InitialRV, a.FinalRV = initRV, finalRV
					if len(o.Errors) > 0 || containerChanged {
						a.IdentityChangedWithError = true
					}
				}
			case "captured":
				if idx < len(parsed) && parsed[idx].root != nil {
					if idPayload, ok := parsed[idx].root.(map[string]any); ok {
						expUID, _ := idPayload["expected_uid"].(string)
						obsUID, _ := idPayload["observed_uid"].(string)
						if expUID != "" && obsUID == expUID {
							a.Identity = IdentityVerified
							a.IdentityObsID = o.ID
							a.ExpectedUID = expUID
							a.ObservedUID = obsUID
						}
					}
				}
			}
		}

		// Log observations.
		if o.Source == "kubernetes/pods/log" || o.Format == "log" {
			stream := LogStream(o)
			if o.State == "captured" || o.State == "sampled" {
				a.AnyLogsSampled = true
				switch stream {
				case "current":
					a.CurrentLogsSampled = true
				case "previous":
					a.PreviousLogsSampled = true
				}
				if diagnosticLogLine.MatchString(o.Payload) {
					a.LogErrorsFound = true
				}
			} else if o.State == "unavailable" || o.State == "changed" {
				if stream == "previous" {
					a.PreviousLogsUnavailable = true
				}
				if o.State == "changed" && len(o.Errors) > 0 {
					a.DiscardedLogs = true
				}
			}
			continue
		}

		if o.Format != "json" || (o.State != "captured" && o.State != "sampled") {
			continue
		}
		if idx >= len(parsed) || parsed[idx].root == nil {
			// A successful read with no retained facts cannot support an all-clear.
			targetUnhealthy = true
			continue
		}
		rootMap, ok := parsed[idx].root.(map[string]any)
		if !ok {
			continue
		}

		switch {
		case o.Source == "kubernetes/events":
			if count, ok := rootMap["warning_count"].(float64); ok {
				a.WarningEventsFound = a.WarningEventsFound || count > 0
			} else if events, ok := rootMap["events"].([]any); ok {
				// v1 and demo captures without a typed aggregate retain the array.
				for _, raw := range events {
					event, _ := raw.(map[string]any)
					if status, _ := event["status"].(string); strings.EqualFold(status, "Warning") {
						a.WarningEventsFound = true
					}
				}
			} else {
				targetUnhealthy = true
				continue
			}
			a.eventSources = append(a.eventSources, o.ID)

		case o.Source == "kubernetes/pods" && inv.Target.Kind == "pods":
			if !jsonRefEquals(rootMap, inv.Target) {
				continue
			}
			status, _ := rootMap["status"].(string)
			a.TargetStatus = status
			a.TargetStatusObsID = o.ID
			details, _ := rootMap["details"].(map[string]any)
			a.PodContainers = core.PodContainerTotals(details)

			condStatus := map[string]string{}
			if conds, ok := details["conditions"].([]any); ok {
				for n, raw := range conds {
					cm, _ := raw.(map[string]any)
					if cm == nil {
						continue
					}
					ct, _ := cm["type"].(string)
					csVal, _ := cm["status"].(string)
					if ct != "" {
						condStatus[ct] = csVal
					}
					if ct == "Ready" {
						a.TargetReadyCondStatus = csVal
						if n < len(condStatusPtrs) {
							a.TargetReadyCondPtr = condStatusPtrs[n]
						}
					}
				}
			}
			gatesSatisfied := true
			if gates, ok := details["readiness_gates"].([]any); ok {
				for _, rawGate := range gates {
					if gType, ok := rawGate.(string); ok && gType != "" {
						if condStatus[gType] != "True" {
							gatesSatisfied = false
						}
					}
				}
			}
			if o.State == "captured" && status == "Running" && a.PodContainers.AllReady() && a.PodContainers.ZeroRestarts() && a.TargetReadyCondStatus == "True" && gatesSatisfied {
				targetHealthy = true
			} else {
				targetUnhealthy = true
			}

		case o.Source == "kubernetes/pods" && inv.Target.Kind != "pods" && inv.Target.Kind != "nodes":
			// Sampled child Pods for a Deployment/StatefulSet/DaemonSet/Job.
			if podsList, ok := rootMap["pods"].([]any); ok {
				a.childPodsSource = o.ID
				if uCnt, ok := rootMap["unhealthy_count"].(float64); ok && uCnt > 0 {
					a.ChildPodsUnhealthy = int(uCnt)
					childUnhealthy = true
				}
				for _, raw := range podsList {
					pm, _ := raw.(map[string]any)
					if pm == nil {
						continue
					}
					details, _ := pm["details"].(map[string]any)
					totals := core.PodContainerTotals(details)
					if sampledPodHasSignal(pm, totals) {
						childUnhealthy = true
					}
					if totals.Restarts > 0 {
						a.ChildPodRestartsFound = true
					}
				}
			}

		case o.Source == "kubernetes/pods" && inv.Target.Kind == "nodes":
			if _, hasPods := rootMap["pods"].([]any); hasPods {
				a.childPodsSource = o.ID
				if cnt, ok := rootMap["count"].(float64); ok && cnt > 0 {
					a.NodeNonRunningPods = int(cnt)
					childUnhealthy = true
				}
			}

		case (o.Source == "kubernetes/deployments" || o.Source == "kubernetes/statefulsets" || o.Source == "kubernetes/daemonsets" || o.Source == "kubernetes/jobs") && o.Ref == inv.Target && o.State == "captured":
			if !jsonRefEquals(rootMap, inv.Target) {
				continue
			}
			status, _ := rootMap["status"].(string)
			a.TargetStatus = status
			a.TargetStatusObsID = o.ID
			switch o.Source {
			case "kubernetes/deployments":
				if status == "Available" {
					targetHealthy = true
				} else {
					targetUnhealthy = true
				}
			case "kubernetes/statefulsets", "kubernetes/daemonsets":
				if status == "Ready" {
					targetHealthy = true
				} else {
					targetUnhealthy = true
				}
			case "kubernetes/jobs":
				failedCount := float64(0)
				if details, _ := rootMap["details"].(map[string]any); details != nil {
					failedCount, _ = details["failed"].(float64)
				}
				if status == "Complete" && failedCount == 0 {
					targetHealthy = true
				} else {
					targetUnhealthy = true
				}
			}

		case o.Source == "kubix/routing-analysis" && inv.Target.Kind == "services" && o.State == "captured":
			a.TargetStatusObsID = o.ID
			if h, ok := rootMap["healthy"].(bool); ok {
				if h {
					targetHealthy = true
				} else {
					targetUnhealthy = true
				}
			}

		case o.Source == "kubernetes/nodes" && inv.Target.Kind == "nodes" && o.State == "captured":
			if !jsonRefEquals(rootMap, inv.Target) {
				continue
			}
			status, _ := rootMap["status"].(string)
			a.TargetStatus = status
			a.TargetStatusObsID = o.ID
			details, _ := rootMap["details"].(map[string]any)
			nodeOK := status == "Ready" && details["unschedulable"] != true
			if conds, ok := details["conditions"].([]any); ok {
				for n, raw := range conds {
					cm, _ := raw.(map[string]any)
					ct, _ := cm["type"].(string)
					cs, _ := cm["status"].(string)
					if ct == "Ready" && cs == "True" && n < len(condStatusPtrs) {
						a.TargetReadyCondPtr = condStatusPtrs[n]
					}
					if (ct == "MemoryPressure" || ct == "DiskPressure" || ct == "PIDPressure" || ct == "NetworkUnavailable") && cs == "True" {
						nodeOK = false
					}
				}
			}
			if nodeOK {
				targetHealthy = true
			} else {
				targetUnhealthy = true
			}
		}
	}

	a.Healthy = targetHealthy &&
		!targetUnhealthy &&
		!childUnhealthy &&
		!a.WarningEventsFound &&
		!a.LogErrorsFound &&
		!a.DiscardedLogs &&
		a.Identity != IdentityReplaced &&
		a.Identity != IdentityUnavailable &&
		!a.IdentityChangedWithError
	return a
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
	return gapsSectionParsed(inv, parseJSONObservations(inv))
}

func gapsSectionParsed(inv *core.Investigation, parsed []parsedObservation) string {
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
	for idx, o := range inv.Observations {
		sampled = sampled || o.State == "sampled"
		if gap := parsed[idx].gap; gap != "" {
			id := ""
			for _, c := range inv.Citations {
				if c.ObservationID == o.ID && c.JSONPointer == "" && c.LineStart == 0 {
					id = " [" + c.ID + "]"
					break
				}
			}
			add(gap, id)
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
