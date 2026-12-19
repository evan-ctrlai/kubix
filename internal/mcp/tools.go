package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/redact"
)

const (
	maxCitationExcerptBytes = 16 * 1024
	mcpTruncationSuffix     = "\n...[TRUNCATED TO 64 KiB MCP RESPONSE BUDGET]"
)

var readOnlyAnnotations = map[string]any{
	"readOnlyHint":    true,
	"destructiveHint": false,
	"idempotentHint":  true,
	"openWorldHint":   false,
}

var allowedResourceKinds = []string{
	"pods", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs",
	"services", "endpointslices", "events", "nodes",
}

var allowedResourceKindSet = map[string]bool{
	"pods": true, "deployments": true, "replicasets": true, "statefulsets": true,
	"daemonsets": true, "jobs": true, "services": true, "endpointslices": true,
	"events": true, "nodes": true,
}

var cachedToolsListJSON = mustMarshalToolsList(buildToolCatalog())

func mustMarshalToolsList(tools []map[string]any) []byte {
	data, err := json.Marshal(map[string]any{"tools": tools})
	if err != nil {
		panic("kubix mcp: failed to encode static tool catalog: " + err.Error())
	}
	return data
}

// toolsListResult returns an isolated JSON copy of the static tool catalog so
// callers cannot mutate shared catalog maps or backing slices in place.
func toolsListResult() json.RawMessage {
	return json.RawMessage(bytes.Clone(cachedToolsListJSON))
}

func buildToolCatalog() []map[string]any {
	return []map[string]any{
		{
			"name":        "kubix_collect_bundle",
			"description": "Collect a bounded, pre-redacted, [E#]-cited Kubernetes incident bundle for a workload (pod, deployment, statefulset, daemonset, job, service, node) or namespace snapshot. Prefer this tool first for failure investigation.",
			"annotations": readOnlyAnnotations,
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"kind":      map[string]any{"type": "string", "enum": []string{"pod", "deployment", "statefulset", "daemonset", "job", "service", "node", "namespace", "pods", "deployments", "statefulsets", "daemonsets", "jobs", "services", "nodes"}},
					"name":      map[string]any{"type": "string", "maxLength": 253, "description": "Workload or node name (optional when kind=namespace)."},
					"namespace": map[string]any{"type": "string", "maxLength": 63, "description": "Namespace within the pinned scope (defaults to pinned namespace)."},
					"container": map[string]any{"type": "string", "maxLength": 63, "description": "Optional explicit container name for pod bundles."},
					"format":    map[string]any{"type": "string", "enum": []string{"md", "json"}, "default": "md"},
					"verbose":   map[string]any{"type": "boolean", "default": false},
				},
				"required": []string{"kind"},
			},
		},
		{
			"name":        "kubix_read_citation",
			"description": "Inspect the exact pre-redacted captured JSON field or log lines behind an [E#] citation from an earlier kubix_collect_bundle call in this session without re-querying the live cluster.",
			"annotations": readOnlyAnnotations,
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"investigation_id": map[string]any{"type": "string", "maxLength": 128},
					"citation_id":      map[string]any{"type": "string", "maxLength": 32, "description": "Citation ID such as E7 or E25."},
				},
				"required": []string{"investigation_id", "citation_id"},
			},
		},
		{
			"name":        "kubix_list_resources",
			"description": "List one bounded, pre-redacted page (1-100 items) of read-only Kubernetes resources within the pinned scope. Secrets are never accessible.",
			"annotations": readOnlyAnnotations,
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"kind":      map[string]any{"type": "string", "enum": allowedResourceKinds},
					"namespace": map[string]any{"type": "string", "maxLength": 63},
					"query":     map[string]any{"type": "string", "maxLength": 200},
					"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
				},
				"required": []string{"kind"},
			},
		},
		{
			"name":        "kubix_get_resource",
			"description": "Read a sanitized single Kubernetes resource projection within the pinned scope. Env vars, commands, arbitrary annotations, and Secrets are excluded.",
			"annotations": readOnlyAnnotations,
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"kind":      map[string]any{"type": "string", "enum": allowedResourceKinds},
					"name":      map[string]any{"type": "string", "maxLength": 253},
					"namespace": map[string]any{"type": "string", "maxLength": 63},
				},
				"required": []string{"kind", "name"},
			},
		},
		{
			"name":        "kubix_pod_logs",
			"description": "Read a bounded, pre-redacted log sample (max 100 lines / 16 KiB / last 15 minutes) for one pod container, with UID re-verification.",
			"annotations": readOnlyAnnotations,
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"pod":       map[string]any{"type": "string", "maxLength": 253},
					"namespace": map[string]any{"type": "string", "maxLength": 63},
					"container": map[string]any{"type": "string", "maxLength": 63},
					"previous":  map[string]any{"type": "boolean", "default": false},
				},
				"required": []string{"pod"},
			},
		},
	}
}

func (s *Server) callToolGuarded(ctx context.Context, name string, rawArgs json.RawMessage) (out map[string]any) {
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return toolError("request cancelled")
	}
	defer func() {
		if recover() != nil {
			out = toolError("internal tool error; check cluster connectivity and read permissions")
		}
	}()

	switch name {
	case "kubix_collect_bundle":
		return s.toolCollectBundle(ctx, rawArgs)
	case "kubix_read_citation":
		return s.toolReadCitation(rawArgs)
	case "kubix_list_resources":
		return s.toolListResources(ctx, rawArgs)
	case "kubix_get_resource":
		return s.toolGetResource(ctx, rawArgs)
	case "kubix_pod_logs":
		return s.toolPodLogs(ctx, rawArgs)
	default:
		return toolError("unknown tool: " + name)
	}
}

func (s *Server) toolCollectBundle(ctx context.Context, rawArgs json.RawMessage) map[string]any {
	var args struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
		Container string `json:"container"`
		Format    string `json:"format"`
		Verbose   bool   `json:"verbose"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return toolError("invalid arguments: " + err.Error())
	}
	kind, err := normalizeCollectKind(args.Kind)
	if err != nil {
		return toolError(err.Error())
	}
	ns, err := s.resolveNamespace(kind, args.Namespace)
	if err != nil {
		return toolError(err.Error())
	}
	name := strings.TrimSpace(args.Name)
	if kind != "namespace" && name == "" {
		return toolError("name is required for kind " + kind)
	}
	if kind == "namespace" {
		if pinned := s.backend.Namespace(); pinned != "" && name != "" && name != pinned {
			return toolError(fmt.Sprintf("namespace %q is outside the pinned scope (%q)", name, pinned))
		}
		if name == "" {
			name = ns
			if name == "" {
				name = "all-namespaces"
			}
		} else {
			ns = name
		}
	}
	if args.Container != "" && kind != "pods" {
		return toolError("container is only supported when kind is pod")
	}
	format := strings.ToLower(strings.TrimSpace(args.Format))
	if format == "" {
		format = "md"
	}
	if format != "md" && format != "json" {
		return toolError("format must be md or json")
	}

	collector, ok := s.backend.(core.ResourceCollector)
	if !ok {
		return toolError("active backend does not support captured bundle collection")
	}
	target := core.ResourceRef{Kind: kind, Namespace: ns, Name: name}
	if kind == "nodes" {
		target.Namespace = ""
	}
	callCtx, cancel := context.WithTimeout(ctx, s.collectTimeout)
	defer cancel()
	inv := collector.CollectInvestigation(callCtx, target, strings.TrimSpace(args.Container), nil)
	outcome := core.EvaluateInvestigationOutcome(inv)
	if callCtx.Err() != nil {
		outcome = *core.OutcomeFromContextErr(callCtx.Err())
	}
	if !outcome.Usable {
		msg := outcome.Message
		if msg == "" {
			msg = "no usable cluster evidence was collected"
		}
		if len(outcome.Gaps) > 0 {
			limit := min(len(outcome.Gaps), 5)
			msg = fmt.Sprintf("%s (%s): %s", msg, outcome.Status, strings.Join(outcome.Gaps[:limit], "; "))
		}
		return toolError(msg)
	}
	b := bundle.Build(inv, s.version, s.demo)
	b.Investigation.Outcome = outcome.Clone()
	s.storeInvestigationOwned(b.Investigation)

	resp := s.baseEnvelope()
	resp["investigation_id"] = b.Investigation.ID
	resp["target"] = b.Target
	resp["schema_version"] = b.SchemaVersion
	resp["redaction_summary"] = b.RedactionSummary
	resp["outcome"] = outcome
	if format == "json" {
		resp["bundle"] = b
	} else {
		resp["markdown"] = bundle.RenderMarkdown(b, args.Verbose)
	}
	return toolJSON(resp, false)
}

func (s *Server) toolReadCitation(rawArgs json.RawMessage) map[string]any {
	var args struct {
		InvestigationID string `json:"investigation_id"`
		CitationID      string `json:"citation_id"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return toolError("invalid arguments: " + err.Error())
	}
	inv := s.lookupInvestigation(strings.TrimSpace(args.InvestigationID))
	if inv == nil {
		return toolError("investigation_id not found in current session cache; collect a bundle first")
	}
	obs, cit, ok := inv.ResolveCitation(strings.TrimSpace(args.CitationID))
	if !ok {
		return toolError("citation_id not found in captured investigation")
	}

	var excerpt any
	resolved := false
	if cit.JSONPointer != "" {
		if val, found := core.JSONPointerValue(obs.Payload, cit.JSONPointer); found {
			excerpt = boundCitationValue(redact.Value(val, 16000))
			resolved = true
		}
	} else if cit.LineStart > 0 {
		lines := strings.Split(strings.TrimSuffix(obs.Payload, "\n"), "\n")
		if cit.LineStart >= 1 && cit.LineEnd >= cit.LineStart && cit.LineEnd <= len(lines) {
			excerpt, _ = redact.TruncateUTF8String(redact.Text(strings.Join(lines[cit.LineStart-1:cit.LineEnd], "\n"), 16000), maxCitationExcerptBytes, "\n[TRUNCATED]")
			resolved = true
		}
	}
	if !resolved {
		excerpt, _ = redact.TruncateUTF8String(redact.Text(obs.Payload, 16000), maxCitationExcerptBytes, "\n[TRUNCATED]")
	}

	resp := s.baseEnvelope()
	resp["investigation_id"] = inv.ID
	resp["citation"] = cit
	resp["observation"] = map[string]any{
		"id":               obs.ID,
		"title":            obs.Title,
		"source":           obs.Source,
		"ref":              obs.Ref,
		"captured_at":      obs.CapturedAt,
		"state":            obs.State,
		"resource_version": obs.ResourceVersion,
		"query":            obs.Query,
		"notes":            obs.Notes,
		"errors":           obs.Errors,
	}
	resp["excerpt"] = excerpt
	return toolJSON(resp, false)
}

func (s *Server) toolListResources(ctx context.Context, rawArgs json.RawMessage) map[string]any {
	var args struct {
		Kind      string `json:"kind"`
		Namespace string `json:"namespace"`
		Query     string `json:"query"`
		Limit     int    `json:"limit"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return toolError("invalid arguments: " + err.Error())
	}
	if !allowedResourceKindSet[args.Kind] {
		return toolError("unsupported kind: " + args.Kind)
	}
	ns, err := s.resolveNamespace(args.Kind, args.Namespace)
	if err != nil {
		return toolError(err.Error())
	}
	if args.Limit == 0 {
		args.Limit = 30
	}
	if args.Limit < 1 || args.Limit > 100 {
		return toolError("limit must be between 1 and 100")
	}
	callCtx, cancel := context.WithTimeout(ctx, defaultReadTimeout)
	defer cancel()
	res := s.backend.ListResources(callCtx, args.Kind, ns, args.Query, args.Limit)
	stats := redactToolResult(&res)
	resp := s.baseEnvelope()
	resp["kind"] = args.Kind
	resp["resources"] = res.Resources
	resp["data"] = res.Data
	resp["errors"] = res.Errors
	resp["redaction_summary"] = stats
	return toolJSON(resp, len(res.Errors) > 0 && len(res.Resources) == 0)
}

func (s *Server) toolGetResource(ctx context.Context, rawArgs json.RawMessage) map[string]any {
	var args struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return toolError("invalid arguments: " + err.Error())
	}
	if !allowedResourceKindSet[args.Kind] {
		return toolError("unsupported kind: " + args.Kind)
	}
	if strings.TrimSpace(args.Name) == "" {
		return toolError("name is required")
	}
	ns, err := s.resolveNamespace(args.Kind, args.Namespace)
	if err != nil {
		return toolError(err.Error())
	}
	if args.Kind != "nodes" && ns == "" {
		return toolError("namespace is required to inspect a specific resource")
	}
	callCtx, cancel := context.WithTimeout(ctx, defaultReadTimeout)
	defer cancel()
	res := s.backend.GetResource(callCtx, args.Kind, ns, strings.TrimSpace(args.Name))
	stats := redactToolResult(&res)
	resp := s.baseEnvelope()
	resp["resources"] = res.Resources
	resp["errors"] = res.Errors
	resp["redaction_summary"] = stats
	return toolJSON(resp, len(res.Errors) > 0 && len(res.Resources) == 0)
}

func (s *Server) toolPodLogs(ctx context.Context, rawArgs json.RawMessage) map[string]any {
	var args struct {
		Pod       string `json:"pod"`
		Namespace string `json:"namespace"`
		Container string `json:"container"`
		Previous  bool   `json:"previous"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return toolError("invalid arguments: " + err.Error())
	}
	if strings.TrimSpace(args.Pod) == "" {
		return toolError("pod is required")
	}
	ns, err := s.resolveNamespace("pods", args.Namespace)
	if err != nil {
		return toolError(err.Error())
	}
	if ns == "" {
		return toolError("namespace is required to read pod logs")
	}
	callCtx, cancel := context.WithTimeout(ctx, defaultReadTimeout)
	defer cancel()
	res := s.backend.PodLogs(callCtx, ns, strings.TrimSpace(args.Pod), strings.TrimSpace(args.Container), args.Previous)
	stats := redactToolResult(&res)
	resp := s.baseEnvelope()
	resp["data"] = res.Data
	resp["errors"] = res.Errors
	resp["redaction_summary"] = stats
	return toolJSON(resp, len(res.Errors) > 0)
}

func (s *Server) resolveNamespace(kind, requested string) (string, error) {
	pinned := s.backend.Namespace()
	req := strings.TrimSpace(requested)
	if pinned != "" && req != "" && req != pinned {
		return "", fmt.Errorf("namespace %q is outside the pinned scope (%q)", req, pinned)
	}
	if kind == "nodes" {
		return "", nil
	}
	if req == "" {
		return pinned, nil
	}
	return req, nil
}

func boundCitationValue(val any) any {
	if s, ok := val.(string); ok {
		out, _ := redact.TruncateUTF8String(s, maxCitationExcerptBytes, "\n[TRUNCATED]")
		return out
	}
	encoded, err := json.Marshal(val)
	if err != nil {
		out, _ := redact.TruncateUTF8String(redact.Text(fmt.Sprint(val), 16000), maxCitationExcerptBytes, "\n[TRUNCATED]")
		return out
	}
	if len(encoded) <= maxCitationExcerptBytes {
		return val
	}
	out, _ := redact.TruncateUTF8Bytes(encoded, maxCitationExcerptBytes, "\n[TRUNCATED]")
	return out
}

func (s *Server) baseEnvelope() map[string]any {
	scope := s.backend.Namespace()
	if scope == "" {
		scope = "all-namespaces"
	}
	return map[string]any{
		"context":                s.backend.ContextName(),
		"namespace_scope":        scope,
		"demo":                   s.demo,
		"untrusted_cluster_data": true,
		"trust_boundary":         trustBoundaryNote,
	}
}

func normalizeCollectKind(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pod", "pods":
		return "pods", nil
	case "deployment", "deployments":
		return "deployments", nil
	case "statefulset", "statefulsets":
		return "statefulsets", nil
	case "daemonset", "daemonsets":
		return "daemonsets", nil
	case "job", "jobs":
		return "jobs", nil
	case "service", "services":
		return "services", nil
	case "node", "nodes":
		return "nodes", nil
	case "namespace", "namespaces":
		return "namespace", nil
	default:
		return "", fmt.Errorf("unsupported bundle kind %q", raw)
	}
}

func redactToolResult(res *core.ToolResult) redact.Stats {
	var total redact.Stats
	for i := range res.Resources {
		r := &res.Resources[i]
		var st redact.Stats
		r.Status, st = redact.TextWithStats(r.Status, 16000)
		total.Add(st)
		r.Summary, st = redact.TextWithStats(r.Summary, 16000)
		total.Add(st)
		var v any
		v, st = redact.ValueWithStats(r.Details, 16000)
		total.Add(st)
		r.Details, _ = v.(map[string]any)
	}
	if res.Data != nil {
		v, st := redact.ValueWithStats(res.Data, 16000)
		total.Add(st)
		res.Data, _ = v.(map[string]any)
	}
	for i := range res.Errors {
		var st redact.Stats
		res.Errors[i], st = redact.TextWithStats(res.Errors[i], 2000)
		total.Add(st)
	}
	return total
}

func decodeStrictJSON(raw json.RawMessage, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if dec.Decode(&trailing) != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}

func toolError(message string) map[string]any {
	return map[string]any{
		"isError": true,
		"content": []map[string]any{
			{"type": "text", "text": redact.Text(message, 2000)},
		},
	}
}

func truncateMCPResponse(encoded []byte, maxBytes int) string {
	out, _ := redact.TruncateUTF8Bytes(encoded, maxBytes, mcpTruncationSuffix)
	return out
}

func toolJSON(payload map[string]any, isError bool) map[string]any {
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return toolError("failed to encode tool response")
	}
	text := truncateMCPResponse(encoded, maxResponseBytes)
	return map[string]any{
		"isError": isError,
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
	}
}
