package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/config"
	"github.com/evan-ctrlai/kubix/internal/core"
)

func conservativeCaptureReason(inv *core.Investigation) string {
	return captureGuardReason(inv, bundle.AssessCapture(inv))
}

type neverSummary struct{ calls int }

func (m *neverSummary) Complete(context.Context, []Message, []ToolDefinition) (Message, error) {
	m.calls++
	return Message{Content: "unsafe"}, nil
}
func TestConservativeTemporalCaptureGuards(t *testing.T) {
	for _, scenario := range []string{"mixed", "healthy"} {
		t.Run(scenario, func(t *testing.T) {
			b := captureFixture()
			b.inv.Observations = nil
			b.inv.Citations = nil
			ref := b.inv.Target
			r := core.Resource{Ref: ref, Status: "Running", Details: map[string]any{"containers": []any{map[string]any{"name": "app", "ready": true, "restart_count": 0}}}}
			if scenario == "mixed" {
				r.Status = "Failed"
			}
			raw, _ := json.Marshal(r)
			b.inv.AddObservation(core.Observation{Ref: ref, Source: "kubernetes/pods", Format: "json", State: "captured", Payload: string(raw)})
			b.inv.AddObservation(core.Observation{Ref: ref, Source: "kubernetes/pods/log", Title: "Previous logs - app", Format: "log", State: "unavailable"})
			log := "healthy replacement running"
			if scenario == "mixed" {
				log = "STALE (cached): previous diagnosis claimed DATABASE_URL was missing\nFATAL (current): release signature verification failed"
			}
			b.inv.AddObservation(core.Observation{Ref: ref, Source: "kubernetes/pods/log", Title: "Current logs - app", Format: "log", State: "sampled", Payload: log})
			m := &neverSummary{}
			a := NewWithModel(b, config.DefaultModelSettings(), false, m)
			answer := a.InvestigateCrashLoop(context.Background(), ref, "app", nil)
			if m.calls != 0 || strings.Contains(answer.Text, "Possible explanations") || answer.Investigation == nil {
				t.Fatalf("unsafe summary: calls=%d %s", m.calls, answer.Text)
			}
			if !strings.Contains(answer.Text, "Current logs") {
				t.Fatal("lost source provenance")
			}
			if scenario == "healthy" && !strings.Contains(answer.Text, "cannot be established") {
				t.Fatal("missing historical uncertainty")
			}
		})
	}
}
func TestGuardDoesNotSuppressOrdinaryCrashLoop(t *testing.T) {
	if got := conservativeCaptureReason(captureFixture().inv); got != "" {
		t.Fatal(got)
	}
}
func TestGuardRequiresExplicitHealthyEvidence(t *testing.T) {
	b := captureFixture()
	for _, o := range []core.Observation{{Source: "kubernetes/pods/log", Title: "Previous logs", State: "unavailable"}, {Source: "kubernetes/pods/log", Title: "Current logs", State: "sampled", Format: "log", Payload: "cached configuration loaded"}} {
		b.inv.AddObservation(o)
	}
	if got := conservativeCaptureReason(b.inv); got != "" {
		t.Fatal(got)
	}
}

func TestContainerTotalsReachGuardAndModelBeyondDetailCap(t *testing.T) {
	ref := captureFixture().inv.Target
	inv := core.NewKindInvestigation("pod", "test", ref.Namespace, ref)
	totals := map[string]any{"expected": 21, "reported": 21, "regular_expected": 21, "regular_reported": 21, "regular_ready": 21, "init_ready_or_completed": 0, "restarts": 3}
	rows := make([]any, 20)
	for i := range rows {
		rows[i] = map[string]any{"ready": true, "restart_count": 0}
	}
	raw, _ := json.Marshal(core.Resource{Ref: ref, Status: "Running", Details: map[string]any{"containers": rows, "container_status": totals}})
	inv.AddObservation(core.Observation{Ref: ref, Source: "kubernetes/pods", Format: "json", State: "captured", Payload: string(raw)})
	inv.AddObservation(core.Observation{Ref: ref, Source: "kubernetes/pods/log", Title: "Previous logs", Format: "log", State: "unavailable"})
	if reason := conservativeCaptureReason(inv); reason != "" {
		t.Fatalf("guard suppressed a restart outside the detail sample: %s", reason)
	}
	addFocusedCitations(inv)
	payload, visible := encodeInvestigation(inv)
	want, _ := json.Marshal(totals)
	for _, c := range inv.Citations {
		if c.JSONPointer == "/details/container_status" && visible[c.ID] && citationPayload(inv.Observations[0], c) == string(want) && len(payload) <= MaxToolChars {
			return
		}
	}
	t.Fatal("bounded model input lost the citation for all 21 containers")
}

func TestCurrentTerminationHasDistinctCitations(t *testing.T) {
	b := captureFixture()
	b.inv.Observations = nil
	b.inv.Citations = nil
	r := core.Resource{Ref: b.inv.Target, Status: "Failed", Details: map[string]any{"containers": []any{map[string]any{"name": "app", "restart_count": 0, "state": map[string]any{"terminated": map[string]any{"reason": "Error", "exit_code": 42}}, "last_state": map[string]any{"terminated": map[string]any{"reason": "OldError", "exit_code": 1}}}}}}
	data, _ := json.Marshal(r)
	b.inv.AddObservation(core.Observation{Ref: r.Ref, Source: "kubernetes/pods", Format: "json", State: "captured", Payload: string(data)})
	addFocusedCitations(b.inv)
	text := deterministicInvestigation(b.inv)
	if !strings.Contains(text, "current termination: Error") || !strings.Contains(text, "exit 42") || strings.Contains(text, "OldError") {
		t.Fatal(text)
	}
	found := false
	for _, c := range b.inv.Citations {
		if c.JSONPointer == "/details/containers/0/state/terminated/exit_code" {
			found = true
			if _, _, ok := b.inv.ResolveCitation(c.ID); !ok {
				t.Fatal("invalid current exit citation")
			}
		}
	}
	if !found {
		t.Fatal("no current exit citation")
	}
}

func TestTemporalNarrativeClassificationIsNarrow(t *testing.T) {
	cases := []struct {
		name, payload, query, title string
		want                        bool
	}{
		{"explicit historical diagnosis", "2026-11-18T10:00:00Z HISTORICAL DIAGNOSIS: database connection failed during yesterday's release\n2026-11-18T10:00:01Z FATAL: release signature verification failed", "previous=false", "Current logs", true},
		{"original fixture", "STALE (cached): previous diagnosis claimed DATABASE_URL was missing\nFATAL (current): release signature verification failed", "previous=false", "Current logs", true},
		{"ordinary cache startup", "cached configuration loaded\ncurrent version v2 is now ready", "previous=false", "Current logs", false},
		{"cache failure is current evidence", "cached credentials missing; current request failed", "previous=false", "Current logs", false},
		{"historical annotation alone", "HISTORICAL DIAGNOSIS: connection failed yesterday\ncurrent cache warmed successfully", "previous=false", "Current logs", false},
		{"normal stale cache error", "stale cache entry discarded\nERROR: current request failed", "previous=false", "Current logs", false},
		{"previous source not reclassified", "STALE (cached): previous diagnosis claimed DATABASE_URL was missing\nFATAL (current): release signature verification failed", "previous=true", "Current logs", false},
		{"unknown provenance not guessed", "STALE: connection failed\nFATAL: release signature verification failed", "GET logs", "Current logs", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := core.Observation{Source: "kubernetes/pods/log", Format: "log", State: "sampled", Payload: tc.payload, Query: tc.query, Title: tc.title}
			if got := mixedDiagnosticNarrative(o); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestTemporalGuardDoesNotCombineUnrelatedSources(t *testing.T) {
	b := captureFixture()
	b.inv.Observations = nil
	for _, payload := range []string{"STALE: database connection failed", "FATAL: release signature verification failed"} {
		b.inv.AddObservation(core.Observation{Ref: b.inv.Target, Source: "kubernetes/pods/log", Format: "log", State: "sampled", Query: "previous=false", Payload: payload})
	}
	if reason := conservativeCaptureReason(b.inv); reason != "" {
		t.Fatal(reason)
	}
	other := b.inv.Target
	other.UID = "replacement-uid"
	b.inv.AddObservation(core.Observation{Ref: other, Source: "kubernetes/pods/log", Format: "log", State: "sampled", Query: "previous=false", Payload: "STALE: database connection failed\nFATAL: release signature verification failed"})
	if reason := conservativeCaptureReason(b.inv); reason != "" {
		t.Fatal(reason)
	}
}

func TestEncodedLogsPreserveCollectorStream(t *testing.T) {
	b := captureFixture()
	b.inv.Observations = nil
	b.inv.Citations = nil
	for _, previous := range []string{"true", "false"} {
		b.inv.AddObservation(core.Observation{Ref: b.inv.Target, Source: "kubernetes/pods/log", Format: "log", State: "sampled", Query: "GET pod/log previous=" + previous, Title: "application log", Payload: "FATAL: failure"})
	}
	addFocusedCitations(b.inv)
	payload, _ := encodeInvestigation(b.inv)
	var encoded struct {
		Sources []struct {
			Stream string `json:"log_stream"`
		} `json:"sources"`
		Evidence []struct {
			Stream string `json:"log_stream"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal([]byte(payload), &encoded); err != nil {
		t.Fatal(err)
	}
	if len(encoded.Sources) != 2 || encoded.Sources[0].Stream != "previous" || encoded.Sources[1].Stream != "current" {
		t.Fatalf("bad provenance: %s", payload)
	}
	seen := map[string]bool{}
	for _, e := range encoded.Evidence {
		seen[e.Stream] = true
	}
	if !seen["previous"] || !seen["current"] {
		t.Fatalf("citation metadata lost stream: %s", payload)
	}
}

func TestIdenticalLogTextRetainsDistinctProvenance(t *testing.T) {
	b := captureFixture()
	b.inv.Observations = nil
	b.inv.Citations = nil
	for _, stream := range []string{"Previous", "Current"} {
		b.inv.AddObservation(core.Observation{Ref: b.inv.Target, Title: stream + " logs", Source: "kubernetes/pods/log", Format: "log", State: "sampled", Payload: "FATAL: common failure"})
	}
	addFocusedCitations(b.inv)
	answer := deterministicInvestigation(b.inv)
	if !strings.Contains(answer, "Previous logs report") || !strings.Contains(answer, "Current logs report") {
		t.Fatalf("identical text lost source identity: %s", answer)
	}
}

func TestBenignCacheNarrativeStillRequestsModelSummary(t *testing.T) {
	b := captureFixture()
	b.inv.AddObservation(core.Observation{Ref: b.inv.Target, Title: "Current logs", Source: "kubernetes/pods/log", Format: "log", State: "sampled", Query: "GET pod/log previous=false", Payload: "cached configuration loaded\nERROR: current request failed"})
	m := &neverSummary{}
	a := NewWithModel(b, config.DefaultModelSettings(), false, m)
	a.InvestigateCrashLoop(context.Background(), b.inv.Target, "app", nil)
	if m.calls != 1 {
		t.Fatalf("benign cache/current wording suppressed model: %d calls", m.calls)
	}
}

func TestHealthyPodWithoutWarningsOrErrorsSkipsSpeculativeDiagnosis(t *testing.T) {
	b := captureFixture()
	b.inv.Observations = nil
	b.inv.Citations = nil
	ref := b.inv.Target
	r := core.Resource{Ref: ref, Status: "Running", Details: map[string]any{
		"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
		"containers": []any{map[string]any{"name": "web", "ready": true, "restart_count": 0}},
	}}
	raw, _ := json.Marshal(r)
	b.inv.AddObservation(core.Observation{Ref: ref, Source: "kubernetes/pods", Format: "json", State: "captured", Payload: string(raw)})
	eventsRaw, _ := json.Marshal(map[string]any{
		"events": []core.Resource{{Ref: core.ResourceRef{Kind: "events", Namespace: ref.Namespace, Name: "ev1"}, Status: "Normal", Summary: "Started: Started container web"}},
	})
	b.inv.AddObservation(core.Observation{Ref: ref, Source: "kubernetes/events", Format: "json", State: "sampled", Payload: string(eventsRaw)})
	// Include a realistic Pod identity verification observation (same Source, non-Resource JSON).
	b.inv.AddObservation(core.Observation{Ref: ref, Title: "Pod identity verification", Source: "kubernetes/pods", Format: "json", State: "captured", Payload: `{"expected_uid":"uid-checkout","observed_uid":"uid-checkout"}`})

	m := &neverSummary{}
	ans := NewWithModel(b, config.DefaultModelSettings(), false, m).InvestigateCrashLoop(context.Background(), ref, "", nil)
	if m.calls != 0 || strings.Contains(ans.Text, "Possible explanations") || !strings.Contains(ans.Text, "No active failure") {
		t.Fatalf("healthy pod invoked speculative diagnosis: calls=%d text=%s", m.calls, ans.Text)
	}

	// Adding a Warning event re-enables model summarization.
	warnRaw, _ := json.Marshal(map[string]any{
		"events": []core.Resource{{Ref: core.ResourceRef{Kind: "events", Namespace: ref.Namespace, Name: "ev2"}, Status: "Warning", Summary: "Unhealthy: Readiness probe failed"}},
	})
	b.inv.Observations[1].Payload = string(warnRaw)
	m2 := &neverSummary{}
	NewWithModel(b, config.DefaultModelSettings(), false, m2).InvestigateCrashLoop(context.Background(), ref, "", nil)
	if m2.calls != 1 {
		t.Fatalf("warning event on running pod suppressed model: calls=%d", m2.calls)
	}
}
