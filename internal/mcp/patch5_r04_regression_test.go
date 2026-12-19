package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/demo"
	"github.com/evan-ctrlai/kubix/internal/kube"
)

type hugeMarkdownCollectorBackend struct {
	*demo.Backend
	inv   *core.Investigation
	calls atomic.Int32
}

func (b *hugeMarkdownCollectorBackend) CollectInvestigation(ctx context.Context, target core.ResourceRef, container string, onEvent func(string)) *core.Investigation {
	b.calls.Add(1)
	return b.inv.Clone()
}

func decodeToolTextJSON(t *testing.T, res map[string]any) (string, map[string]any) {
	t.Helper()
	content, ok := res["content"].([]map[string]any)
	if !ok || len(content) != 1 {
		t.Fatalf("unexpected tool content: %#v", res)
	}
	text, ok := content[0]["text"].(string)
	if !ok {
		t.Fatalf("content[0].text is not a string: %#v", content[0])
	}
	if len(text) > maxResponseBytes {
		t.Fatalf("tool text len %d exceeded maxResponseBytes %d", len(text), maxResponseBytes)
	}
	if !utf8.ValidString(text) {
		t.Fatalf("tool text is not valid UTF-8")
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(text), &decoded); err != nil {
		t.Fatalf("tool text is not valid JSON (%v); len=%d tail=%q", err, len(text), text[max(0, len(text)-120):])
	}
	return text, decoded
}

func TestR04ToolJSONExactEncodingBoundariesAndEscaping(t *testing.T) {
	// Measure base JSON overhead for {"payload":""}.
	base, err := json.MarshalIndent(map[string]any{"payload": ""}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	overhead := len(base)

	for _, delta := range []int{-1, 0, 1} {
		name := fmt.Sprintf("encoded_limit_%+d", delta)
		t.Run(name, func(t *testing.T) {
			targetPayloadLen := maxResponseBytes - overhead + delta
			res := toolJSON(map[string]any{"payload": strings.Repeat("a", targetPayloadLen)}, false)
			if res["isError"] != false {
				t.Fatalf("unexpected isError=%v", res["isError"])
			}
			text, decoded := decodeToolTextJSON(t, res)
			if delta <= 0 {
				if len(text) != maxResponseBytes+delta {
					t.Fatalf("expected exact len %d, got %d", maxResponseBytes+delta, len(text))
				}
				if decoded["truncated"] == true {
					t.Fatalf("in-budget response should not be marked truncated")
				}
			} else {
				if len(text) > maxResponseBytes {
					t.Fatalf("over-budget response exceeded limit: %d", len(text))
				}
				if decoded["truncated"] != true {
					t.Fatalf("over-budget response missing truncated=true: %+v", decoded)
				}
			}
		})
	}

	t.Run("dense Unicode, heavily escaped JSON text, and malformed UTF-8 stay parseable and bounded", func(t *testing.T) {
		cases := []struct {
			name    string
			payload string
		}{
			{"dense 3-byte Unicode", strings.Repeat("界", 30000)},
			{"dense 4-byte emoji", strings.Repeat("🚀", 25000)},
			{"heavily escaped chars", strings.Repeat("\"<>&\\\n", 15000)},
			{"malformed UTF-8 prefix", "\xff\xfe" + strings.Repeat("a", 70000)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := toolJSON(map[string]any{"payload": tc.payload}, false)
				if res["isError"] != false {
					t.Fatalf("%s returned error: %+v", tc.name, res)
				}
				text, decoded := decodeToolTextJSON(t, res)
				if decoded["truncated"] != true {
					t.Fatalf("%s expected truncated=true", tc.name)
				}
				if tc.name == "dense 3-byte Unicode" || tc.name == "dense 4-byte emoji" {
					if strings.ContainsRune(text, '\ufffd') {
						t.Fatalf("%s split a valid multibyte rune into U+FFFD", tc.name)
					}
				}
				if tc.name == "malformed UTF-8 prefix" {
					p, _ := decoded["payload"].(string)
					if !strings.Contains(p, "aaaa") {
						t.Fatalf("leading malformed byte wiped trailing valid text: %q", p)
					}
				}
			})
		}
	})

	t.Run("impossible-to-fit payload returns bounded explicit tool error", func(t *testing.T) {
		hugeUnshrinkable := map[string]any{}
		for i := 0; i < 3000; i++ {
			hugeUnshrinkable[fmt.Sprintf("fixed_key_%04d_unshrinkable_metadata", i)] = i
		}
		res := toolJSON(hugeUnshrinkable, false)
		if res["isError"] != true {
			t.Fatalf("unfit payload expected isError=true, got %+v", res["isError"])
		}
		content := res["content"].([]map[string]any)[0]["text"].(string)
		if len(content) > maxResponseBytes || !utf8.ValidString(content) {
			t.Fatalf("error response violated bounds: len=%d valid=%v", len(content), utf8.ValidString(content))
		}
	})
}

func TestR04OversizedBundleCompactEnvelopeAndZeroReadCitationResolution(t *testing.T) {
	const ns = "scale"
	var objs []runtime.Object
	bigMsg := strings.Repeat("再起動ループ発生·detail ", 45)
	for i := 0; i < 40; i++ {
		name := fmt.Sprintf("worker-%03d", i)
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name: name, Namespace: ns, UID: types.UID("uid-" + name),
				Labels: map[string]string{"app": "worker", "shard": fmt.Sprintf("%03d", i)},
			},
			Spec: corev1.PodSpec{NodeName: "node-1", Containers: []corev1.Container{{Name: "worker", Image: "registry.example/worker:1.0"}}},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: "worker", Ready: false, RestartCount: int32(i + 1),
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: bigMsg}},
				}},
			},
		})
	}
	for i := 0; i < 25; i++ {
		name := fmt.Sprintf("ev-%02d", i)
		objs = append(objs, &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Name: name, Namespace: ns, UID: types.UID("uid-" + name)},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "worker-000", Namespace: ns, UID: "uid-worker-000"},
			Type:           "Warning", Reason: "BackOff", Message: bigMsg,
		})
	}
	replicas := int32(2)
	objs = append(objs, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: ns, UID: "uid-dep-1", Generation: 2},
		Spec:       appsv1.DeploymentSpec{Replicas: &replicas},
		Status:     appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 2, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1, UnavailableReplicas: 1},
	})

	api := fake.NewClientset(objs...)
	var disableReads atomic.Bool
	var postDisableReads atomic.Int32
	api.PrependReactor("*", "*", func(action ktesting.Action) (bool, runtime.Object, error) {
		if disableReads.Load() {
			postDisableReads.Add(1)
			return true, nil, errors.New("backend reads disabled")
		}
		return false, nil, nil
	})

	srv := NewServer(kube.NewWithClient(api, "scale-ctx", ns), "0.3.0-test", false, 30*time.Second)

	// 1) Collect oversized JSON bundle.
	collectArgs, _ := json.Marshal(map[string]any{"kind": "namespace", "namespace": ns, "format": "json"})
	res := srv.callToolGuarded(context.Background(), "kubix_collect_bundle", collectArgs)
	if res["isError"] != false {
		t.Fatalf("oversized collect_bundle failed: %+v", res)
	}
	_, env := decodeToolTextJSON(t, res)
	if env["truncated"] != true {
		t.Fatalf("oversized JSON bundle should return compact truncated envelope, got keys=%v", env)
	}
	invID, _ := env["investigation_id"].(string)
	if invID == "" || env["schema_version"] != "kubix.bundle/v1" || env["untrusted_cluster_data"] != true {
		t.Fatalf("compact envelope missing required metadata: %+v", env)
	}
	if _, ok := env["coverage"].(map[string]any); !ok {
		t.Fatalf("compact envelope missing coverage metadata: %+v", env)
	}
	citIDs, ok := env["citation_ids"].([]any)
	if !ok || len(citIDs) == 0 {
		t.Fatalf("compact envelope missing advertised citation_ids: %+v", env)
	}

	// Pick an advertised citation that resolves to a concrete JSON pointer value if available.
	cached := srv.lookupInvestigation(invID)
	if cached == nil {
		t.Fatalf("full sanitized capture was not retained in session cache")
	}
	origObsCount := len(cached.Observations)
	origCitCount := len(cached.Citations)

	chosenCID := citIDs[len(citIDs)-1].(string)
	for _, rawCID := range citIDs {
		cid := rawCID.(string)
		if _, cit, ok := cached.ResolveCitation(cid); ok && cit.JSONPointer != "" {
			chosenCID = cid
			break
		}
	}
	origObs, origCit, ok := cached.ResolveCitation(chosenCID)
	if !ok {
		t.Fatalf("advertised citation %s did not resolve in cached investigation", chosenCID)
	}
	var expectedVal any
	if origCit.JSONPointer != "" {
		var found bool
		expectedVal, found = core.JSONPointerValue(origObs.Payload, origCit.JSONPointer)
		if !found {
			t.Fatalf("expected original value for pointer %s", origCit.JSONPointer)
		}
	}

	// 2) Disable ALL backend reads and resolve the advertised citation via kubix_read_citation!
	disableReads.Store(true)
	readArgs, _ := json.Marshal(map[string]any{"investigation_id": invID, "citation_id": chosenCID})
	readRes := srv.callToolGuarded(context.Background(), "kubix_read_citation", readArgs)
	if readRes["isError"] != false {
		t.Fatalf("kubix_read_citation(%s) failed after disabling backend: %+v", chosenCID, readRes)
	}
	if got := postDisableReads.Load(); got != 0 {
		t.Fatalf("kubix_read_citation performed %d backend reads, want 0", got)
	}
	_, readEnv := decodeToolTextJSON(t, readRes)
	if readEnv["investigation_id"] != invID {
		t.Fatalf("investigation_id changed: got %v want %s", readEnv["investigation_id"], invID)
	}
	if readEnv["excerpt"] == nil {
		t.Fatalf("citation excerpt missing: %+v", readEnv)
	}
	if expectedVal != nil {
		gotJSON, _ := json.Marshal(readEnv["excerpt"])
		wantJSON, _ := json.Marshal(expectedVal)
		if string(gotJSON) != string(wantJSON) {
			t.Fatalf("citation %s excerpt mismatch: got %s want %s", chosenCID, gotJSON, wantJSON)
		}
	}
	afterCached := srv.lookupInvestigation(invID)
	if len(afterCached.Observations) != origObsCount || len(afterCached.Citations) != origCitCount {
		t.Fatalf("cached investigation mutated during citation read")
	}

	// 2b) Oversized Markdown bundle also stays valid JSON <= 64 KiB with real citation_ids.
	disableReads.Store(false)
	mdCollectArgs, _ := json.Marshal(map[string]any{"kind": "namespace", "namespace": ns, "format": "md", "verbose": true})
	mdRes := srv.callToolGuarded(context.Background(), "kubix_collect_bundle", mdCollectArgs)
	if mdRes["isError"] != false {
		t.Fatalf("oversized md collect_bundle failed: %+v", mdRes)
	}
	_, mdEnv := decodeToolTextJSON(t, mdRes)
	if mdEnv["schema_version"] != "kubix.bundle/v1" || mdEnv["untrusted_cluster_data"] != true {
		t.Fatalf("md envelope missing schema/trust metadata: %+v", mdEnv)
	}
	if mdText, ok := mdEnv["markdown"].(string); !ok || mdText == "" {
		t.Fatalf("md envelope missing markdown text: %+v", mdEnv)
	}

	// 3) Also verify oversized list_resources reduces by whole items into valid JSON.
	disableReads.Store(false)
	listArgs, _ := json.Marshal(map[string]any{"kind": "pods", "namespace": ns, "limit": 100})
	listRes := srv.callToolGuarded(context.Background(), "kubix_list_resources", listArgs)
	if listRes["isError"] != false {
		t.Fatalf("oversized list_resources failed: %+v", listRes)
	}
	_, listEnv := decodeToolTextJSON(t, listRes)
	if listEnv["truncated"] != true {
		t.Fatalf("oversized list_resources expected truncated=true")
	}
	resources, ok := listEnv["resources"].([]any)
	if !ok || len(resources) == 0 || len(resources) >= 40 {
		t.Fatalf("expected whole-item reduced resources (0 < len < 40), got len=%d", len(resources))
	}
	if listEnv["omitted_resources"] == nil || listEnv["returned_resources"] == nil {
		t.Fatalf("missing omitted/returned resource counts in truncated list response")
	}
}

func TestR04OversizedMarkdownBundleAndPodLogsStayValidJSON(t *testing.T) {
	// Markdown envelope with huge markdown string stays valid JSON <= 64 KiB.
	res := toolJSON(map[string]any{
		"context":                "ctx",
		"namespace_scope":        "apps",
		"untrusted_cluster_data": true,
		"trust_boundary":         trustBoundaryNote,
		"investigation_id":       "inv-1",
		"schema_version":         "kubix.bundle/v1",
		"markdown":               strings.Repeat("line with \"quotes\" and <tags> and 界\n", 4000),
	}, false)
	if res["isError"] != false {
		t.Fatalf("oversized markdown envelope failed: %+v", res)
	}
	_, decoded := decodeToolTextJSON(t, res)
	if decoded["truncated"] != true || decoded["investigation_id"] != "inv-1" {
		t.Fatalf("oversized markdown envelope lost metadata or truncation flag: %+v", decoded)
	}

	// Pod logs with heavy JSON escaping stays valid JSON <= 64 KiB.
	logRes := toolJSON(map[string]any{
		"context":                "ctx",
		"namespace_scope":        "apps",
		"untrusted_cluster_data": true,
		"trust_boundary":         trustBoundaryNote,
		"data": map[string]any{
			"logs": strings.Repeat("\"<&\n\\", 16000),
		},
	}, false)
	if logRes["isError"] != false {
		t.Fatalf("oversized escaped pod logs failed: %+v", logRes)
	}
	_, logDecoded := decodeToolTextJSON(t, logRes)
	if logDecoded["truncated"] != true {
		t.Fatalf("oversized escaped pod logs missing truncated=true")
	}

	// Single oversized resource reduces details cleanly into valid JSON <= 64 KiB.
	bigResource := core.Resource{
		Ref:     core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "huge", UID: "u1"},
		Status:  "Running",
		Summary: "Ready 1/1",
		Details: map[string]any{"blob": strings.Repeat("\"<&\n", 20000)},
	}
	getRes := toolJSON(map[string]any{
		"context":                "ctx",
		"namespace_scope":        "apps",
		"untrusted_cluster_data": true,
		"trust_boundary":         trustBoundaryNote,
		"resources":              []core.Resource{bigResource},
	}, false)
	if getRes["isError"] != false {
		t.Fatalf("oversized get_resource failed: %+v", getRes)
	}
	_, getDecoded := decodeToolTextJSON(t, getRes)
	if getDecoded["truncated"] != true {
		t.Fatalf("oversized get_resource missing truncated=true")
	}

	// Heavily escaped 16 KiB citation excerpt (expands > 64 KiB under JSON escaping)
	// stays valid JSON <= 64 KiB AND keeps raw excerpt <= 16 KiB.
	escapedLine := strings.Repeat("<>&\"\\", 3200) // 16,000 raw bytes -> ~80,000 JSON-escaped bytes
	inv := core.NewKindInvestigation("pod", "ctx", "apps", core.ResourceRef{Kind: "pods", Namespace: "apps", Name: "esc", UID: "u-esc"})
	inv.AddObservation(core.Observation{
		Title: "Escaped Log", Source: "kubernetes/pods/log", Ref: inv.Target, State: "sampled", Format: "log", Payload: escapedLine,
	})
	cit, err := inv.AddCitation(core.EvidenceCitation{ObservationID: "O1", Label: "line 1", LineStart: 1, LineEnd: 1})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(kube.NewWithClient(fake.NewClientset(), "ctx", "apps"), "0.3.0-test", false, 30*time.Second)
	srv.storeInvestigationOwned(inv)
	citArgs, _ := json.Marshal(map[string]string{"investigation_id": inv.ID, "citation_id": cit.ID})
	citRes := srv.toolReadCitation(citArgs)
	if citRes["isError"] != false {
		t.Fatalf("heavily escaped kubix_read_citation failed: %+v", citRes)
	}
	_, citDecoded := decodeToolTextJSON(t, citRes)
	if citDecoded["truncated"] != true {
		t.Fatalf("heavily escaped kubix_read_citation expected truncated=true")
	}
	if ex, ok := citDecoded["excerpt"].(string); !ok || len(ex) > maxCitationExcerptBytes || !utf8.ValidString(ex) {
		t.Fatalf("citation excerpt violated 16 KiB UTF-8 cap: type=%T len=%d", citDecoded["excerpt"], len(ex))
	}

	// End-to-end kubix_collect_bundle(format="md", verbose=true) exceeding 64 KiB stays a valid JSON
	// envelope with truncated=true, coverage, citation_ids, and zero-read kubix_read_citation follow-up.
	hugeInv := core.NewKindInvestigation("pod", "ctx", "demo", core.ResourceRef{Kind: "pods", Namespace: "demo", Name: "noisy", UID: "u-noisy"})
	var logLines strings.Builder
	for l := 0; l < 15; l++ {
		logLines.WriteString(fmt.Sprintf("error: line-%02d %s\n", l, strings.Repeat("界\"<>&\\", 65)))
	}
	for i := 0; i < 12; i++ {
		hugeInv.AddObservation(core.Observation{
			Title:   fmt.Sprintf("Pod log chunk %d", i),
			Source:  "kubernetes/pods/log",
			Ref:     hugeInv.Target,
			State:   "sampled",
			Format:  "log",
			Payload: fmt.Sprintf("error: chunk-%d-marker\n%s", i, logLines.String()),
		})
	}
	mdBackend := &hugeMarkdownCollectorBackend{Backend: demo.New(), inv: hugeInv}
	mdSrv := NewServer(mdBackend, "0.3.0-test", true, 30*time.Second)
	mdArgs, _ := json.Marshal(map[string]any{"kind": "pod", "name": "noisy", "format": "md", "verbose": true})
	mdRes := mdSrv.callToolGuarded(context.Background(), "kubix_collect_bundle", mdArgs)
	if mdRes["isError"] != false {
		t.Fatalf("oversized md bundle failed: %+v", mdRes)
	}
	_, mdEnv := decodeToolTextJSON(t, mdRes)
	if mdEnv["truncated"] != true {
		t.Fatalf("oversized md bundle expected truncated=true, got %+v", mdEnv["truncated"])
	}
	mdCits, ok := mdEnv["citation_ids"].([]any)
	if !ok || len(mdCits) == 0 {
		t.Fatalf("oversized md bundle missing citation_ids: %+v", mdEnv)
	}
	callsBefore := mdBackend.calls.Load()
	readMDArgs, _ := json.Marshal(map[string]any{
		"investigation_id": mdEnv["investigation_id"],
		"citation_id":      mdCits[0],
	})
	readMDRes := mdSrv.callToolGuarded(context.Background(), "kubix_read_citation", readMDArgs)
	if readMDRes["isError"] != false {
		t.Fatalf("kubix_read_citation on oversized md bundle failed: %+v", readMDRes)
	}
	if mdBackend.calls.Load() != callsBefore {
		t.Fatalf("kubix_read_citation triggered extra collector call")
	}
	_, readMDEnv := decodeToolTextJSON(t, readMDRes)
	if readMDEnv["investigation_id"] != mdEnv["investigation_id"] {
		t.Fatalf("investigation_id mismatch after md citation read")
	}
}
