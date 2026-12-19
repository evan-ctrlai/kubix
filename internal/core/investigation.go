package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Observation holds an immutable serialized read. Later Kubernetes reads never
// replace Payload. Resource payloads are sanitized Resource JSON; logs are text.
type Observation struct {
	ID              string      `json:"id"`
	Title           string      `json:"title"`
	Source          string      `json:"source"`
	Ref             ResourceRef `json:"ref"`
	ResourceVersion string      `json:"resource_version,omitempty"`
	CapturedAt      time.Time   `json:"captured_at"`
	State           string      `json:"state"` // captured, sampled, unavailable, changed
	Query           string      `json:"query"`
	Format          string      `json:"format"` // json or log
	Payload         string      `json:"payload"`
	Errors          []string    `json:"errors,omitempty"`
	Notes           []string    `json:"notes,omitempty"`
}

// ContainerTotals covers declared regular and init containers, including
// those outside the bounded detail list. Only regular containers count in
// READY. Restart counts include reported statuses from both groups.
type ContainerTotals struct {
	Expected, Reported                             int
	RegularExpected, RegularReported, RegularReady int
	InitReadyOrCompleted                           int
	Restarts                                       int64
}

func (t ContainerTotals) Missing() int {
	return t.Expected - t.Reported
}

func (t ContainerTotals) Complete() bool {
	return t.Expected > 0 && t.Missing() == 0
}

func (t ContainerTotals) AllReady() bool {
	return t.Complete() && t.RegularExpected > 0 && t.RegularReady == t.RegularExpected &&
		t.RegularReady+t.InitReadyOrCompleted == t.Expected
}

func (t ContainerTotals) ZeroRestarts() bool {
	return t.Complete() && t.Restarts == 0
}

// DetailInt accepts integer counters from native fixtures and JSON projections.
func DetailInt(value any) (int, bool) {
	switch v := value.(type) {
	case int:
		return v, true
	case int32:
		return int(v), true
	case int64:
		if int64(int(v)) == v {
			return int(v), true
		}
	case float64:
		if float64(int(v)) == v {
			return int(v), true
		}
	}
	return 0, false
}

// PodContainerTotals prefers the full projection. Only older v1 captures
// and demo fixtures need to reconstruct counts from individual rows.
func PodContainerTotals(details map[string]any) ContainerTotals {
	var t ContainerTotals
	if raw, present := details["container_status"]; present {
		m, _ := raw.(map[string]any)
		t.Expected, _ = DetailInt(m["expected"])
		t.RegularExpected, _ = DetailInt(m["regular_expected"])
		t.RegularReported, _ = DetailInt(m["regular_reported"])
		t.RegularReady, _ = DetailInt(m["regular_ready"])
		t.InitReadyOrCompleted, _ = DetailInt(m["init_ready_or_completed"])
		if restarts, ok := DetailInt(m["restarts"]); ok && restarts >= 0 {
			t.Restarts = int64(restarts)
			t.Reported, _ = DetailInt(m["reported"])
		}
		return t
	}
	rows, _ := details["containers"].([]any)
	t.Expected = len(rows)
	for _, raw := range rows {
		c, _ := raw.(map[string]any)
		if restarts, ok := DetailInt(c["restart_count"]); ok && restarts >= 0 {
			t.Reported++
			t.Restarts += int64(restarts)
		}
		if c["kind"] == "init" {
			state, _ := c["state"].(map[string]any)
			term, _ := state["terminated"].(map[string]any)
			exit, terminated := DetailInt(term["exit_code"])
			if c["ready"] == true || (terminated && exit == 0) {
				t.InitReadyOrCompleted++
			}
			continue
		}
		t.RegularExpected++
		if ready, known := c["ready"].(bool); known {
			t.RegularReported++
			if ready {
				t.RegularReady++
			}
		}
	}
	return t
}

// EvidenceCitation addresses a captured observation, an RFC6901 JSON pointer,
// or an inclusive range of one-based log lines. IDs are local to an investigation.
type EvidenceCitation struct {
	ID            string `json:"id"`
	ObservationID string `json:"observation_id"`
	Label         string `json:"label"`
	JSONPointer   string `json:"json_pointer,omitempty"`
	LineStart     int    `json:"line_start,omitempty"`
	LineEnd       int    `json:"line_end,omitempty"`
}

// RedactionStats records integer counts of scrubbed items and sanitizations
// during capture. It never records or exposes redacted values.
// SecretsRedacted and SensitiveKeysRedacted measure credential/key redactions;
// ControlsStripped and Truncations measure terminal-control stripping and
// bounded size truncations separately.
type RedactionStats struct {
	SecretsRedacted       int `json:"secrets_redacted"`
	SensitiveKeysRedacted int `json:"sensitive_keys_redacted"`
	ControlsStripped      int `json:"controls_stripped"`
	Truncations           int `json:"truncations"`
}

func (r *RedactionStats) Add(other RedactionStats) {
	r.SecretsRedacted += other.SecretsRedacted
	r.SensitiveKeysRedacted += other.SensitiveKeysRedacted
	r.ControlsStripped += other.ControlsStripped
	r.Truncations += other.Truncations
}

// RedactedTotal returns only secret and sensitive-key redactions.
func (r RedactionStats) RedactedTotal() int {
	return r.SecretsRedacted + r.SensitiveKeysRedacted
}

// SanitizedTotal returns non-secret sanitization counts (stripped controls and truncations).
func (r RedactionStats) SanitizedTotal() int {
	return r.ControlsStripped + r.Truncations
}

// Total returns all recorded transformations across redaction and sanitization.
func (r RedactionStats) Total() int {
	return r.RedactedTotal() + r.SanitizedTotal()
}

type Investigation struct {
	ID           string             `json:"id"`
	Kind         string             `json:"kind"`
	Context      string             `json:"context"`
	Namespace    string             `json:"namespace"`
	Target       ResourceRef        `json:"target"`
	StartedAt    time.Time          `json:"started_at"`
	FinishedAt   time.Time          `json:"finished_at"`
	Resources    []Resource         `json:"resources"`
	Observations []Observation      `json:"observations"`
	Citations    []EvidenceCitation `json:"citations"`
	Limitations  []string           `json:"limitations,omitempty"`
	Redactions   RedactionStats     `json:"redactions"`
	Outcome      *OperationOutcome  `json:"outcome,omitempty"`
}

// CrashLoopCollector is an optional, narrowly scoped read-only capability.
// Implementations must sanitize and bound payloads before capturing them.
type CrashLoopCollector interface {
	CollectCrashLoop(ctx context.Context, target ResourceRef, container string, onEvent func(string)) *Investigation
}

// ResourceCollector captures bounded, sequential read-only evidence for any
// supported target resource (pods, deployments, statefulsets, daemonsets, jobs,
// services, nodes) or namespace snapshot (target.Kind == "namespace").
type ResourceCollector interface {
	CollectInvestigation(ctx context.Context, target ResourceRef, container string, onEvent func(string)) *Investigation
}

// CrashLoopInvestigator lets the terminal pass an explicit container choice
// without encoding tool arguments in the user's natural-language question.
type CrashLoopInvestigator interface {
	InvestigateCrashLoop(ctx context.Context, target ResourceRef, container string, onEvent func(string)) Answer
}

// ResourceInvestigator runs a bounded captured-evidence investigation for any
// supported resource target.
type ResourceInvestigator interface {
	Investigate(ctx context.Context, target ResourceRef, container string, onEvent func(string)) Answer
}

var investigationSequence atomic.Uint64

func NewInvestigation(contextName, namespace string, target ResourceRef) *Investigation {
	return NewKindInvestigation("crashloop", contextName, namespace, target)
}

// NewKindInvestigation constructs an investigation with an explicit kind such
// as "pod", "deployment", "statefulset", "daemonset", "job", "service",
// "node", or "namespace".
func NewKindInvestigation(kind, contextName, namespace string, target ResourceRef) *Investigation {
	if kind == "" {
		kind = "crashloop"
	}
	now := time.Now().UTC()
	return &Investigation{
		ID:   fmt.Sprintf("%s-%d-%d", kind, now.UnixNano(), investigationSequence.Add(1)),
		Kind: kind, Context: contextName, Namespace: namespace, Target: target, StartedAt: now,
	}
}

// AddObservation captures a source and creates its full-observation citation.
func (i *Investigation) AddObservation(observation Observation) EvidenceCitation {
	observation.ID = "O" + strconv.Itoa(len(i.Observations)+1)
	if observation.CapturedAt.IsZero() {
		observation.CapturedAt = time.Now().UTC()
	}
	observation.Errors = append([]string(nil), observation.Errors...)
	observation.Notes = append([]string(nil), observation.Notes...)
	i.Observations = append(i.Observations, observation)
	citation := EvidenceCitation{ID: "E" + strconv.Itoa(len(i.Citations)+1), ObservationID: observation.ID, Label: observation.Title}
	i.Citations = append(i.Citations, citation)
	return citation
}

// AddCitation validates a narrow target before making it available to the model.
func (i *Investigation) AddCitation(citation EvidenceCitation) (EvidenceCitation, error) {
	if len(i.Citations) >= 200 {
		return EvidenceCitation{}, errors.New("citation limit reached")
	}
	if citation.LineStart > 0 && citation.LineEnd == 0 {
		citation.LineEnd = citation.LineStart
	}
	var observation *Observation
	for n := range i.Observations {
		if i.Observations[n].ID == citation.ObservationID {
			observation = &i.Observations[n]
			break
		}
	}
	if observation == nil || !validCitationTarget(*observation, citation) {
		return EvidenceCitation{}, errors.New("citation target does not exist in captured evidence")
	}
	citation.ID = "E" + strconv.Itoa(len(i.Citations)+1)
	i.Citations = append(i.Citations, citation)
	return citation, nil
}

func (i *Investigation) ResolveCitation(id string) (Observation, EvidenceCitation, bool) {
	if i == nil {
		return Observation{}, EvidenceCitation{}, false
	}
	for _, citation := range i.Citations {
		if citation.ID != id {
			continue
		}
		for _, observation := range i.Observations {
			if observation.ID == citation.ObservationID && validCitationTarget(observation, citation) {
				return observation, citation, true
			}
		}
	}
	return Observation{}, EvidenceCitation{}, false
}

// PointerCitationSpec describes a candidate JSON pointer citation to register
// against a captured JSON observation.
type PointerCitationSpec struct {
	Pointer     string
	LabelSuffix string
}

// AddJSONCitations validates candidate JSON pointers against one captured JSON
// observation, parsing its payload once, and registers each matching citation.
func (i *Investigation) AddJSONCitations(observationID, labelPrefix string, specs []PointerCitationSpec) []EvidenceCitation {
	if i == nil || len(i.Citations) >= 200 || len(specs) == 0 {
		return nil
	}
	var observation *Observation
	for n := range i.Observations {
		if i.Observations[n].ID == observationID {
			observation = &i.Observations[n]
			break
		}
	}
	if observation == nil || observation.Format != "json" {
		return nil
	}
	var root any
	if json.Unmarshal([]byte(observation.Payload), &root) != nil {
		return nil
	}
	return i.AddJSONCitationsParsed(observation.ID, labelPrefix, root, specs)
}

// AddJSONCitationsParsed validates candidate JSON pointers against a caller-parsed
// JSON root for an existing JSON observation, avoiding redundant json.Unmarshal calls.
func (i *Investigation) AddJSONCitationsParsed(observationID, labelPrefix string, root any, specs []PointerCitationSpec) []EvidenceCitation {
	if i == nil || len(i.Citations) >= 200 || len(specs) == 0 {
		return nil
	}
	var observation *Observation
	for n := range i.Observations {
		if i.Observations[n].ID == observationID {
			observation = &i.Observations[n]
			break
		}
	}
	if observation == nil || observation.Format != "json" {
		return nil
	}
	var added []EvidenceCitation
	for _, spec := range specs {
		if len(i.Citations) >= 200 {
			break
		}
		if spec.Pointer == "" {
			continue
		}
		if _, ok := ResolveJSONPointer(root, spec.Pointer); !ok {
			continue
		}
		citation := EvidenceCitation{
			ID:            "E" + strconv.Itoa(len(i.Citations)+1),
			ObservationID: observation.ID,
			Label:         labelPrefix + spec.LabelSuffix,
			JSONPointer:   spec.Pointer,
		}
		i.Citations = append(i.Citations, citation)
		added = append(added, citation)
	}
	return added
}

func validCitationTarget(observation Observation, citation EvidenceCitation) bool {
	if citation.JSONPointer != "" {
		if observation.Format != "json" || citation.LineStart != 0 || citation.LineEnd != 0 {
			return false
		}
		_, ok := JSONPointerValue(observation.Payload, citation.JSONPointer)
		return ok
	}
	if citation.LineStart != 0 || citation.LineEnd != 0 {
		if observation.Format != "log" || citation.LineStart < 1 || citation.LineEnd < citation.LineStart {
			return false
		}
		if observation.Payload == "" {
			return false
		}
		lineCount := strings.Count(strings.TrimSuffix(observation.Payload, "\n"), "\n") + 1
		return citation.LineEnd <= lineCount
	}
	return true
}

// JSONPointerValue resolves an exact captured JSON field without evaluating an
// expression or consulting a live resource.
func JSONPointerValue(payload, pointer string) (any, bool) {
	var value any
	if json.Unmarshal([]byte(payload), &value) != nil {
		return nil, false
	}
	return ResolveJSONPointer(value, pointer)
}

// ResolveJSONPointer resolves an RFC6901 JSON pointer against an already-decoded
// JSON value without allocating intermediate path slices.
func ResolveJSONPointer(root any, pointer string) (any, bool) {
	if pointer == "" {
		return root, true
	}
	if pointer[0] != '/' {
		return nil, false
	}
	value := root
	rem := pointer[1:]
	for {
		var part string
		slash := strings.IndexByte(rem, '/')
		if slash < 0 {
			part = rem
		} else {
			part = rem[:slash]
		}
		key := part
		if strings.IndexByte(part, '~') >= 0 {
			for n := 0; n < len(part); n++ {
				if part[n] == '~' {
					if n+1 >= len(part) || (part[n+1] != '0' && part[n+1] != '1') {
						return nil, false
					}
					n++
				}
			}
			key = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		}
		switch node := value.(type) {
		case map[string]any:
			var ok bool
			value, ok = node[key]
			if !ok {
				return nil, false
			}
		case []any:
			index, err := strconv.Atoi(key)
			if err != nil || index < 0 || index >= len(node) || strconv.Itoa(index) != key {
				return nil, false
			}
			value = node[index]
		default:
			return nil, false
		}
		if slash < 0 {
			return value, true
		}
		rem = rem[slash+1:]
	}
}

// Clone gives a conversation turn its own evidence metadata and browser rows.
// Immutable serialized payload strings can be shared safely between copies.
func (i *Investigation) Clone() *Investigation {
	if i == nil {
		return nil
	}
	clone := *i
	clone.Observations = append([]Observation(nil), i.Observations...)
	for n := range clone.Observations {
		clone.Observations[n].Errors = append([]string(nil), i.Observations[n].Errors...)
		clone.Observations[n].Notes = append([]string(nil), i.Observations[n].Notes...)
	}
	clone.Citations = append([]EvidenceCitation(nil), i.Citations...)
	clone.Limitations = append([]string(nil), i.Limitations...)
	clone.Resources = append([]Resource(nil), i.Resources...)
	for n := range clone.Resources {
		clone.Resources[n].Details = cloneDetailsMap(i.Resources[n].Details)
	}
	clone.Outcome = i.Outcome.Clone()
	return &clone
}

func cloneDetailsMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	if cloned, ok := cloneJSONValue(src); ok {
		if m, ok := cloned.(map[string]any); ok {
			return m
		}
	}
	data, err := json.Marshal(src)
	if err != nil {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(data, &out) != nil {
		return nil
	}
	return out
}

func cloneJSONValue(v any) (any, bool) {
	switch x := v.(type) {
	case nil, bool, string, float64, float32, int, int32, int64, uint, uint32, uint64:
		return x, true
	case map[string]any:
		if x == nil {
			return nil, true
		}
		out := make(map[string]any, len(x))
		for k, val := range x {
			c, ok := cloneJSONValue(val)
			if !ok {
				return nil, false
			}
			out[k] = c
		}
		return out, true
	case []any:
		if x == nil {
			return nil, true
		}
		out := make([]any, len(x))
		for idx, val := range x {
			c, ok := cloneJSONValue(val)
			if !ok {
				return nil, false
			}
			out[idx] = c
		}
		return out, true
	default:
		return nil, false
	}
}
