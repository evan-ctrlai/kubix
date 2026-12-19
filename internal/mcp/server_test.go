package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/demo"
)

func sendRPC(t *testing.T, srv *Server, lines ...string) []rpcResponse {
	t.Helper()
	input := strings.Join(lines, "\r\n") + "\r\n"
	var stdout, stderr bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &stdout, &stderr); err != nil {
		t.Fatalf("Serve failed: %v (stderr=%s)", err, stderr.String())
	}
	rawLines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if strings.TrimSpace(stdout.String()) == "" {
		return nil
	}
	responses := make([]rpcResponse, 0, len(rawLines))
	for _, line := range rawLines {
		var resp rpcResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("non-JSON stdout line %q: %v", line, err)
		}
		responses = append(responses, resp)
	}
	return responses
}

func TestMCPLifecycleCollectAndReadCitation(t *testing.T) {
	srv := NewServer(demo.New(), "0.3.0-dev", true, 30*time.Second)

	resps := sendRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"pod","name":"checkout-7d9b6-x2k9p","format":"md"}}}`,
	)
	if len(resps) != 4 {
		t.Fatalf("expected 4 responses (notification must not reply), got %d", len(resps))
	}

	// Verify initialize protocol negotiation and serverInfo.
	initRes := resps[0].Result.(map[string]any)
	if initRes["protocolVersion"] != "2025-03-26" {
		t.Fatalf("unexpected protocolVersion: %v", initRes["protocolVersion"])
	}

	// Verify tools/list exposes exactly the 5 read-only tools.
	tools := resps[2].Result.(map[string]any)["tools"].([]any)
	if len(tools) != 5 {
		t.Fatalf("expected 5 tools, got %d", len(tools))
	}
	for _, rawTool := range tools {
		tool := rawTool.(map[string]any)
		ann := tool["annotations"].(map[string]any)
		if ann["readOnlyHint"] != true || ann["destructiveHint"] != false {
			t.Fatalf("tool %v missing read-only annotations: %+v", tool["name"], ann)
		}
	}

	// Extract investigation_id and test kubix_read_citation without live reads.
	callRes := resps[3].Result.(map[string]any)
	if callRes["isError"] != false {
		t.Fatalf("collect bundle returned error: %+v", callRes)
	}
	text := callRes["content"].([]any)[0].(map[string]any)["text"].(string)
	var envelope map[string]any
	if err := json.Unmarshal([]byte(text), &envelope); err != nil {
		t.Fatalf("invalid tool JSON: %v", err)
	}
	if envelope["untrusted_cluster_data"] != true || !strings.Contains(envelope["markdown"].(string), "DATABASE_URL") {
		t.Fatalf("missing untrusted framing or findings: %+v", envelope)
	}
	invID := envelope["investigation_id"].(string)

	citResps := sendRPC(t, srv,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"kubix_read_citation","arguments":{"investigation_id":"`+invID+`","citation_id":"E1"}}}`,
	)
	citText := citResps[0].Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(citText, "checkout-7d9b6-x2k9p") || !strings.Contains(citText, `"untrusted_cluster_data": true`) {
		t.Fatalf("citation read unexpected: %s", citText)
	}
}

func TestMCPScopeEscapeSecretRejectionAndUnknownTools(t *testing.T) {
	srv := NewServer(demo.New(), "0.3.0-dev", true, 30*time.Second)

	resps := sendRPC(t, srv,
		`{"jsonrpc":"2.0","id":"init-str","method":"initialize","params":{"protocolVersion":"2026-09-01"}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"init-str"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kubix_list_resources","arguments":{"kind":"secrets"}}}`,
		`{"jsonrpc":"2.0","id":"ns-escape","method":"tools/call","params":{"name":"kubix_list_resources","arguments":{"kind":"pods","namespace":"kube-system"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"namespace","name":"kube-system"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kubectl_exec","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"pod","name":"checkout-7d9b6-x2k9p","unexpected":true}}}`,
	)
	if len(resps) != 6 {
		t.Fatalf("expected 6 responses (notification must emit zero output), got %d", len(resps))
	}
	if string(resps[0].ID) != `"init-str"` || resps[0].Result.(map[string]any)["protocolVersion"] != latestProtocolVersion {
		t.Fatalf("newer protocol negotiation or string id failed: %+v", resps[0])
	}
	for i := 1; i < len(resps); i++ {
		res, ok := resps[i].Result.(map[string]any)
		if !ok || res["isError"] != true {
			t.Fatalf("request %d should have returned isError=true, got %+v", i, resps[i])
		}
	}
}

func TestToolJSONTruncatesOnUTF8Boundary(t *testing.T) {
	// Multi-byte UTF-8 rune ("·" is 2 bytes) repeated past the 64 KiB MCP budget.
	big := strings.Repeat("·", maxResponseBytes)
	res := toolJSON(map[string]any{"payload": big}, false)
	text := res["content"].([]map[string]any)[0]["text"].(string)
	if len(text) > maxResponseBytes {
		t.Fatalf("toolJSON exceeded 64 KiB budget: len=%d", len(text))
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(text), &decoded); err != nil {
		t.Fatalf("toolJSON produced invalid JSON: %v", err)
	}
	if decoded["truncated"] != true {
		t.Fatalf("expected truncated=true in bounded envelope, got %+v", decoded["truncated"])
	}
	payload, ok := decoded["payload"].(string)
	if !ok || !strings.Contains(payload, "·") || !strings.Contains(payload, "[TRUNCATED]") {
		t.Fatalf("unexpected truncated payload: %q", payload)
	}
	// Ensure valid UTF-8 with no split multibyte runes.
	for _, r := range text {
		if r == '\ufffd' {
			t.Fatal("truncation split a multi-byte UTF-8 rune")
		}
	}
}

func TestToolsListResultIsImmutable(t *testing.T) {
	srv := NewServer(demo.New(), "0.3.0-dev", true, 30*time.Second)
	req := rpcRequest{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list"}
	first := srv.handleRequest(context.Background(), req)
	raw, ok := first.Result.(json.RawMessage)
	if !ok || len(raw) == 0 {
		t.Fatalf("expected json.RawMessage tools/list result, got %T", first.Result)
	}
	original := string(raw)
	// Mutate the returned buffer in place and confirm the cached catalog is unaffected.
	for i := range raw {
		raw[i] = 'X'
	}
	second := srv.handleRequest(context.Background(), req)
	secondRaw, ok := second.Result.(json.RawMessage)
	if !ok || string(secondRaw) != original {
		t.Fatalf("tools/list cache was mutated by caller: got %q", string(secondRaw))
	}
}

func BenchmarkMCPCollectBundleAndReadCitation(b *testing.B) {
	srv := NewServer(demo.New(), "0.3.0-dev", true, 30*time.Second)
	listReq := rpcRequest{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list"}
	collectReq := rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("2"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"kubix_collect_bundle","arguments":{"kind":"pod","name":"checkout-7d9b6-x2k9p","format":"md"}}`),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = srv.handleRequest(context.Background(), listReq)
		resp := srv.handleRequest(context.Background(), collectReq)
		text := resp.Result.(map[string]any)["content"].([]map[string]any)[0]["text"].(string)
		var env struct {
			InvestigationID string `json:"investigation_id"`
		}
		if err := json.Unmarshal([]byte(text), &env); err != nil || env.InvestigationID == "" {
			b.Fatalf("unexpected mcp bundle response: %v", err)
		}
		readReq := rpcRequest{
			JSONRPC: "2.0",
			ID:      json.RawMessage("3"),
			Method:  "tools/call",
			Params:  json.RawMessage(`{"name":"kubix_read_citation","arguments":{"investigation_id":"` + env.InvestigationID + `","citation_id":"E1"}}`),
		}
		_ = srv.handleRequest(context.Background(), readReq)
	}
}

func TestMCPNodeOutOfScopeNamespaceRejectedWhenPinned(t *testing.T) {
	srv := NewServer(demo.New(), "0.3.0-dev", true, 30*time.Second) // pinned to "demo"
	resps := sendRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kubix_list_resources","arguments":{"kind":"nodes","namespace":"kube-system"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kubix_get_resource","arguments":{"kind":"nodes","name":"demo-worker-1","namespace":"kube-system"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"node","name":"demo-worker-1","namespace":"kube-system"}}}`,
	)
	for i, resp := range resps {
		res := resp.Result.(map[string]any)
		if res["isError"] != true {
			t.Fatalf("request %d with out-of-scope namespace on nodes should return isError=true, got %+v", i, res)
		}
	}
}

func TestTruncateMCPResponseStaysWithinBudgetAndHandlesMalformedUTF8(t *testing.T) {
	valid := []byte(strings.Repeat("·", maxResponseBytes))
	got := truncateMCPResponse(valid, maxResponseBytes)
	if len(got) > maxResponseBytes || !utf8.ValidString(got) || !strings.Contains(got, "TRUNCATED") {
		t.Fatalf("valid input overshot budget or broke UTF-8: len=%d valid=%v", len(got), utf8.ValidString(got))
	}
	malformed := append([]byte{0xff}, bytes.Repeat([]byte("a"), maxResponseBytes+128)...)
	gotBad := truncateMCPResponse(malformed, maxResponseBytes)
	if len(gotBad) > maxResponseBytes || !utf8.ValidString(gotBad) || len(gotBad) < maxResponseBytes-128 {
		t.Fatalf("malformed input wiped or invalid: len=%d valid=%v", len(gotBad), utf8.ValidString(gotBad))
	}
}

func TestReadCitationEnforces16KiBByteCap(t *testing.T) {
	srv := NewServer(demo.New(), "0.3.0-dev", true, 30*time.Second)
	inv := core.NewKindInvestigation("pod", "demo-cluster", "demo", core.ResourceRef{Kind: "pods", Namespace: "demo", Name: "big", UID: "u1"})
	// Large JSON object (> 16 KiB) with short string values so redact.Value leaf cap does not shrink it.
	items := make([]string, 80)
	for i := range items {
		items[i] = strings.Repeat("x", 300)
	}
	jsonPayload, _ := json.Marshal(map[string]any{"details": map[string]any{"items": items}})
	inv.AddObservation(core.Observation{
		Title: "Big JSON", Source: "kubernetes/pods", Ref: inv.Target, State: "captured", Format: "json", Payload: string(jsonPayload),
	})
	ptrCit, err := inv.AddCitation(core.EvidenceCitation{ObservationID: "O1", Label: "items", JSONPointer: "/details/items"})
	if err != nil {
		t.Fatalf("AddCitation pointer failed: %v", err)
	}
	// Multi-byte log line: 10000 3-byte runes = 30000 bytes (> 16 KiB) despite <= 16000 runes.
	inv.AddObservation(core.Observation{
		Title: "Big Log", Source: "kubernetes/pods/log", Ref: inv.Target, State: "sampled", Format: "log", Payload: strings.Repeat("界", 10000),
	})
	lineCit, err := inv.AddCitation(core.EvidenceCitation{ObservationID: "O2", Label: "line 1", LineStart: 1, LineEnd: 1})
	if err != nil {
		t.Fatalf("AddCitation line failed: %v", err)
	}
	srv.storeInvestigationOwned(inv)

	for _, cid := range []string{ptrCit.ID, lineCit.ID} {
		args, _ := json.Marshal(map[string]string{"investigation_id": inv.ID, "citation_id": cid})
		res := srv.toolReadCitation(args)
		if res["isError"] != false {
			t.Fatalf("toolReadCitation(%s) failed: %+v", cid, res)
		}
		text := res["content"].([]map[string]any)[0]["text"].(string)
		var env map[string]any
		if err := json.Unmarshal([]byte(text), &env); err != nil {
			t.Fatalf("toolReadCitation(%s) returned invalid JSON: %v", cid, err)
		}
		excerpt, ok := env["excerpt"].(string)
		if !ok || len(excerpt) > maxCitationExcerptBytes || !utf8.ValidString(excerpt) {
			t.Fatalf("citation %s excerpt violated 16 KiB UTF-8 cap: type=%T len=%d", cid, env["excerpt"], len(excerpt))
		}
	}
}

func FuzzTruncateMCPResponse(f *testing.F) {
	f.Add([]byte("hello"), 64)
	f.Add([]byte(strings.Repeat("·", 128)), 64)
	f.Add([]byte(strings.Repeat("🚀", 64)), 65)
	f.Add(append([]byte{0xff}, bytes.Repeat([]byte("a"), 256)...), 128)
	f.Add([]byte{0xc2}, 1)
	f.Add(append(bytes.Repeat([]byte("a"), 60), 0xe2, 0x82), 62)

	f.Fuzz(func(t *testing.T, data []byte, maxBytes int) {
		if maxBytes < 64 {
			maxBytes = 64
		} else if maxBytes > maxResponseBytes {
			maxBytes = 64 + (maxBytes % (maxResponseBytes - 63))
		}
		out := truncateMCPResponse(data, maxBytes)
		if !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 output for len=%d maxBytes=%d", len(data), maxBytes)
		}
		if len(out) > maxBytes {
			t.Fatalf("output len %d exceeded maxBytes %d (input len=%d)", len(out), maxBytes, len(data))
		}
		if len(data) > maxBytes && !strings.Contains(out, "TRUNCATED") {
			t.Fatalf("missing truncation marker for len=%d maxBytes=%d", len(data), maxBytes)
		}
	})
}

type gatedCountingBackend struct {
	*demo.Backend
	inFlight atomic.Int32
	maxSeen  atomic.Int32
}

func (b *gatedCountingBackend) recordEnter() {
	cur := b.inFlight.Add(1)
	for {
		prev := b.maxSeen.Load()
		if cur <= prev || b.maxSeen.CompareAndSwap(prev, cur) {
			break
		}
	}
	time.Sleep(time.Millisecond)
}

func (b *gatedCountingBackend) CollectInvestigation(ctx context.Context, target core.ResourceRef, container string, onEvent func(string)) *core.Investigation {
	b.recordEnter()
	defer b.inFlight.Add(-1)
	return b.Backend.CollectInvestigation(ctx, target, container, onEvent)
}

func (b *gatedCountingBackend) ListResources(ctx context.Context, kind, namespace, query string, limit int) core.ToolResult {
	b.recordEnter()
	defer b.inFlight.Add(-1)
	return b.Backend.ListResources(ctx, kind, namespace, query, limit)
}

func TestConcurrentHandleRequestGateAndStoreSafety(t *testing.T) {
	backend := &gatedCountingBackend{Backend: demo.New()}
	srv := NewServer(backend, "0.3.0-dev", true, 30*time.Second)

	// Seed one investigation so concurrent kubix_read_citation readers overlap with writers
	// and ring-buffer eviction (> maxStoredInvestigations).
	seedResp := srv.handleRequest(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`"seed"`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"kubix_collect_bundle","arguments":{"kind":"pod","name":"checkout-7d9b6-x2k9p","format":"md"}}`),
	})
	seedText := seedResp.Result.(map[string]any)["content"].([]map[string]any)[0]["text"].(string)
	var seedEnv struct {
		InvestigationID string `json:"investigation_id"`
	}
	if err := json.Unmarshal([]byte(seedText), &seedEnv); err != nil || seedEnv.InvestigationID == "" {
		t.Fatalf("seed bundle failed: %v %s", err, seedText)
	}

	const workers = 36
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var req rpcRequest
			switch idx % 4 {
			case 0:
				req = rpcRequest{
					JSONRPC: "2.0",
					ID:      json.RawMessage(fmt.Sprintf(`"collect-%d"`, idx)),
					Method:  "tools/call",
					Params:  json.RawMessage(`{"name":"kubix_collect_bundle","arguments":{"kind":"pod","name":"checkout-7d9b6-x2k9p","format":"md"}}`),
				}
			case 1:
				req = rpcRequest{
					JSONRPC: "2.0",
					ID:      json.RawMessage(fmt.Sprintf(`"list-%d"`, idx)),
					Method:  "tools/call",
					Params:  json.RawMessage(`{"name":"kubix_list_resources","arguments":{"kind":"pods"}}`),
				}
			case 2:
				req = rpcRequest{
					JSONRPC: "2.0",
					ID:      json.RawMessage(fmt.Sprintf(`"cit-%d"`, idx)),
					Method:  "tools/call",
					Params:  json.RawMessage(fmt.Sprintf(`{"name":"kubix_read_citation","arguments":{"investigation_id":%q,"citation_id":"E1"}}`, seedEnv.InvestigationID)),
				}
			default:
				req = rpcRequest{
					JSONRPC: "2.0",
					ID:      json.RawMessage(fmt.Sprintf(`"tools-%d"`, idx)),
					Method:  "tools/list",
				}
			}
			resp := srv.handleRequest(context.Background(), req)
			if resp.Error != nil {
				errCh <- fmt.Errorf("worker %d unexpected RPC error: %+v", idx, resp.Error)
				return
			}
			if idx%4 == 0 || idx%4 == 1 {
				res, ok := resp.Result.(map[string]any)
				if !ok || res["isError"] != false {
					errCh <- fmt.Errorf("worker %d tool failed: %+v", idx, resp.Result)
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if peak := backend.maxSeen.Load(); peak > maxConcurrentCalls {
		t.Fatalf("concurrency gate exceeded: peak in-flight=%d, max=%d", peak, maxConcurrentCalls)
	}
	if peak := backend.maxSeen.Load(); peak == 0 {
		t.Fatalf("expected backend calls to execute through concurrency gate")
	}
}
