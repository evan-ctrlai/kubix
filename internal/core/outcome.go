package core

import (
	"context"
	"errors"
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

// IsSourceObservationUsable reports whether o represents a successful read from
// an actual Kubernetes source (including a successful empty list), rather than
// a failure record, replacement record, identity-only check, or derived summary.
func IsSourceObservationUsable(o Observation) bool {
	if o.State != "captured" && o.State != "sampled" {
		return false
	}
	if len(o.Errors) > 0 {
		return false
	}
	if !strings.HasPrefix(o.Source, "kubernetes/") {
		return false
	}
	if strings.HasSuffix(strings.ToLower(o.Title), "identity verification") {
		return false
	}
	if o.Format == "json" && strings.TrimSpace(o.Payload) == "" {
		return false
	}
	return true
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
		if IsSourceObservationUsable(o) {
			usableSources++
		}
		if o.State == "unavailable" || o.State == "changed" || len(o.Errors) > 0 {
			detail := strings.Join(o.Errors, "; ")
			if detail == "" && len(o.Notes) > 0 {
				detail = strings.Join(o.Notes, "; ")
			}
			if detail != "" {
				addGap(o.Title + " (" + o.State + "): " + detail)
			} else {
				addGap(o.Title + " (" + o.State + ")")
			}
		}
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
