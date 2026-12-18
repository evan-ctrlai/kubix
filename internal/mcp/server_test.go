package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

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
	if !strings.Contains(text, "TRUNCATED TO 64 KiB MCP RESPONSE BUDGET") {
		t.Fatal("expected truncation marker")
	}
	if !strings.HasPrefix(text, "{\n") || !strings.Contains(text, "·") {
		t.Fatal("unexpected truncated payload prefix")
	}
	// Ensure valid UTF-8 after slicing.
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
