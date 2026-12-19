package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// OperationStatus classifies the typed result of a collection or ask operation.
// Callers must inspect this status rather than inferring success from prose or
// parent context state alone.
type OperationStatus string

const (
	StatusCompleted OperationStatus = "completed"
	StatusPartial   OperationStatus = "partial"
	StatusFailed    OperationStatus = "failed"
	StatusCanceled  OperationStatus = "canceled"
	StatusTimedOut  OperationStatus = "timed_out"
	StatusInvalid   OperationStatus = "invalid"
)

// OperationOutcome carries typed status, usability, and bounded gap/error details.
type OperationOutcome struct {
	Status  OperationStatus `json:"status"`
	Usable  bool            `json:"usable"`
	Message string          `json:"message,omitempty"`
	Gaps    []string        `json:"gaps,omitempty"`
}

// Clone returns a deep copy of o.
func (o *OperationOutcome) Clone() *OperationOutcome {
	if o == nil {
		return nil
	}
	cp := *o
	cp.Gaps = append([]string(nil), o.Gaps...)
	return &cp
}

// RetainedEvidence returns the decoded observation and any known gap. A nil
// value means there is no evidence to cite. An empty sample is still evidence.
func (o Observation) RetainedEvidence() (any, string) {
	if o.State == "unavailable" || o.State == "changed" || len(o.Errors) > 0 {
		gap := o.Title + " (" + o.State + ")"
		detail := strings.Join(o.Errors, "; ")
		if detail == "" {
			detail = strings.Join(o.Notes, "; ")
		}
		if detail != "" {
			gap += ": " + detail
		}
		return nil, gap
	}
	if o.Format != "json" {
		return o.Payload, ""
	}
	var root any
	if json.Unmarshal([]byte(o.Payload), &root) != nil || root == nil {
		return nil, o.Title + ": missing or invalid structured evidence"
	}
	m, _ := root.(map[string]any)
	if m["omitted"] == true {
		return nil, o.Title + ": structured payload omitted"
	}
	details, _ := m["details"].(map[string]any)
	if details["omitted"] == true {
		return root, o.Title + ": resource details omitted"
	}
	var loss []string
	if n, _ := m["omitted_count"].(float64); n > 0 {
		loss = append(loss, fmt.Sprintf("%g item(s) omitted", n))
	}
	if limit, _ := m["byte_limit"].(float64); limit > 0 {
		loss = append(loss, fmt.Sprintf("%g KiB observation limit reached", limit/1024))
	}
	if m["more_pages"] == true {
		loss = append(loss, "additional API results were not inspected")
	}
	if m["details_truncated"] == true || ResourceDetailsTruncated(details) {
		loss = append(loss, "resource details truncated")
	}
	if len(loss) > 0 {
		return root, o.Title + ": " + strings.Join(loss, ", ")
	}
	if m["truncated"] == true {
		return root, o.Title + ": sample truncated"
	}
	return root, ""
}

// ResourceDetailsTruncated reports projection loss for a resource on its own
// or as a row of a captured page.
func ResourceDetailsTruncated(details map[string]any) bool {
	return details["labels_truncated"] == true || details["endpoints_truncated"] == true || details["ports_truncated"] == true
}

func (o Observation) sourceOutcome() (bool, string) {
	value, gap := o.RetainedEvidence()
	usable := value != nil && (o.State == "captured" || o.State == "sampled") &&
		strings.HasPrefix(o.Source, "kubernetes/") &&
		!strings.HasSuffix(strings.ToLower(o.Title), "identity verification")
	return usable, gap
}

// IsSourceObservationUsable excludes derived summaries and identity checks.
func IsSourceObservationUsable(o Observation) bool {
	usable, _ := o.sourceOutcome()
	return usable
}

// OutcomeFromContextErr returns a non-usable OperationOutcome for a cancelled or
// expired context, or nil if err is nil.
func OutcomeFromContextErr(err error) *OperationOutcome {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return &OperationOutcome{
			Status:  StatusCanceled,
			Usable:  false,
			Message: "operation cancelled",
		}
	}
	return &OperationOutcome{
		Status:  StatusTimedOut,
		Usable:  false,
		Message: "operation time budget expired",
	}
}

// EvaluateInvestigationOutcome derives the typed outcome for an Investigation
// using actual source observations while honoring any explicit cancellation or
// timeout recorded during collection.
func EvaluateInvestigationOutcome(inv *Investigation) OperationOutcome {
	if inv == nil {
		return OperationOutcome{Status: StatusFailed, Usable: false, Message: "no investigation captured"}
	}
	if inv.Outcome != nil && (inv.Outcome.Status == StatusCanceled || inv.Outcome.Status == StatusTimedOut || inv.Outcome.Status == StatusInvalid) {
		out := *inv.Outcome.Clone()
		out.Usable = false
		return out
	}

	usableSources := 0
	var gaps []string
	seenGap := map[string]bool{}
	addGap := func(msg string) {
		msg = strings.TrimSpace(msg)
		if msg == "" || seenGap[msg] {
			return
		}
		seenGap[msg] = true
		gaps = append(gaps, msg)
	}

	for _, o := range inv.Observations {
		usable, gap := o.sourceOutcome()
		if usable {
			usableSources++
		}
		addGap(gap)
	}

	if usableSources == 0 {
		msg := "no usable cluster evidence was collected"
		if inv.Outcome != nil && inv.Outcome.Message != "" {
			msg = inv.Outcome.Message
		} else if len(gaps) > 0 {
			msg = gaps[0]
		}
		return OperationOutcome{
			Status:  StatusFailed,
			Usable:  false,
			Message: msg,
			Gaps:    gaps,
		}
	}
	if len(gaps) > 0 {
		return OperationOutcome{
			Status: StatusPartial,
			Usable: true,
			Gaps:   gaps,
		}
	}
	return OperationOutcome{
		Status: StatusCompleted,
		Usable: true,
	}
}
