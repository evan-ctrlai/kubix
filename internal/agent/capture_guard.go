package agent

import (
	"regexp"
	"strings"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/core"
)

// These match explicit diagnostic annotations, not ordinary prose containing
// "cached", "current" or "now". They are a narrow ambiguity signal, never a
// classifier of whether an application's historical claim is actually true.
var historicalDiagnosticMarker = regexp.MustCompile(`(?i)(?:^|\s)(?:STALE(?:\s*\([^)]*\))?|HISTORICAL\s+(?:DIAGNOSIS|ERROR|FAILURE)|PREVIOUS\s+DIAGNOSIS)\s*:`)
var failureLogMarker = regexp.MustCompile(`(?i)\b(fatal|panic|exception|error|failed|failure|missing|denied|killed)\b`)

// logStream obtains temporal identity from collector metadata, not log text.
// Old synthetic/test captures without a query can use collector-generated titles.
func logStream(o core.Observation) string {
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

func mixedDiagnosticNarrative(o core.Observation) bool {
	if logStream(o) != "current" || o.Format != "log" || (o.State != "sampled" && o.State != "captured") {
		return false
	}
	historical, otherFailure := false, false
	for _, line := range strings.Split(o.Payload, "\n") {
		annotated := historicalDiagnosticMarker.MatchString(line)
		if annotated && failureLogMarker.MatchString(line) {
			historical = true
		}
		if !annotated && failureLogMarker.MatchString(line) {
			otherFailure = true
		}
	}
	return historical && otherFailure
}

// Conservative fallback gates do not establish a diagnosis. The mixed-log
// gate requires two diagnostic lines in one current-log source: an explicit
// historical diagnosis and a separate failure. It does not compare keywords
// across workloads, streams or unrelated normal cache messages.
func conservativeCaptureReason(inv *core.Investigation) string {
	mixed := false
	for _, o := range inv.Observations {
		if o.Ref.Kind != inv.Target.Kind || o.Ref.Namespace != inv.Target.Namespace || o.Ref.Name != inv.Target.Name || o.Ref.UID != inv.Target.UID {
			continue
		}
		if o.Source == "kubernetes/pods/log" {
			mixed = mixed || mixedDiagnosticNarrative(o)
		}
	}
	if mixed {
		return "A current-log sample contains an explicitly historical diagnostic claim alongside a separate failure message. Showing source-labelled evidence only; the application's annotations do not establish which explanation is true."
	}
	assessment := bundle.AssessCapture(inv)
	if inv.Target.Kind == "pods" &&
		assessment.TargetStatus == "Running" &&
		assessment.PodContainersAllReady &&
		assessment.PodContainersZeroRestart &&
		assessment.PreviousLogsUnavailable &&
		!assessment.WarningEventsFound &&
		!assessment.LogErrorsFound &&
		!assessment.DiscardedLogs &&
		assessment.Identity != bundle.IdentityReplaced &&
		assessment.Identity != bundle.IdentityUnavailable &&
		!assessment.IdentityChangedWithError &&
		assessment.TargetReadyCondStatus != "False" &&
		assessment.TargetReadyCondStatus != "Unknown" {
		return "The captured containers are Ready with zero restarts, but previous logs are unavailable. Earlier failure or recovery cannot be established from this capture; showing observations without a model diagnosis."
	}
	if assessment.Healthy {
		return bundle.HealthyGuardReason(inv, assessment)
	}
	return ""
}
