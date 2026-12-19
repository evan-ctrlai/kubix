package mcpconformance_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

var kubixBin string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "kubix-mcpconformance-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create temp dir: %v\n", err)
		os.Exit(1)
	}
	binName := "kubix"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	kubixBin = filepath.Join(tmpDir, binName)

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to resolve repo root: %v\n", err)
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	build := exec.Command("go", "build", "-o", kubixBin, "./cmd/kubix")
	build.Dir = repoRoot
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build kubix binary: %v\n%s\n", err, string(out))
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

type rpcFrame struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type toolCallResult struct {
	IsError bool `json:"isError"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type mcpProc struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stdout  *bufio.Reader
	stderr  *lockedBuffer
	writeMu sync.Mutex
	cancel  context.CancelFunc
	closed  bool
}

func startMCPBinary(t *testing.T, args ...string) *mcpProc {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	cmd := exec.CommandContext(ctx, kubixBin, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatalf("StdinPipe: %v", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatalf("StdoutPipe: %v", err)
	}
	stderr := &lockedBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("Start kubix %v: %v", args, err)
	}
	p := &mcpProc{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReaderSize(stdoutPipe, 256*1024),
		stderr: stderr,
		cancel: cancel,
	}
	t.Cleanup(func() {
		if !p.closed {
			_ = p.stdin.Close()
			_ = p.cmd.Wait()
		}
		p.cancel()
	})
	return p
}

func (p *mcpProc) sendRaw(line string) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if _, err := io.WriteString(p.stdin, line+"\n"); err != nil {
		return fmt.Errorf("write stdin failed: %w (stderr=%s)", err, p.stderr.String())
	}
	return nil
}

func (p *mcpProc) mustSendRaw(t *testing.T, line string) {
	t.Helper()
	if err := p.sendRaw(line); err != nil {
		t.Fatal(err)
	}
}

func (p *mcpProc) readLine(t *testing.T) string {
	t.Helper()
	line, err := p.stdout.ReadString('\n')
	if err != nil {
		t.Fatalf("read stdout failed: %v (partial=%q stderr=%s)", err, line, p.stderr.String())
	}
	return strings.TrimRight(line, "\r\n")
}

func (p *mcpProc) readFrame(t *testing.T) (rpcFrame, string) {
	t.Helper()
	raw := p.readLine(t)
	var frame rpcFrame
	if err := json.Unmarshal([]byte(raw), &frame); err != nil {
		t.Fatalf("invalid JSON-RPC frame %q: %v", raw, err)
	}
	if frame.JSONRPC != "2.0" {
		t.Fatalf("unexpected jsonrpc version %q in %q", frame.JSONRPC, raw)
	}
	return frame, raw
}

func (p *mcpProc) closeAndWait(t *testing.T) error {
	t.Helper()
	p.closed = true
	if err := p.stdin.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- p.cmd.Wait()
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		_ = p.cmd.Process.Kill()
		<-done
		t.Fatalf("process hung after stdin closed (stderr=%s)", p.stderr.String())
		return nil
	}
}

func writeTestKubeconfig(t *testing.T, serverURL, contextName, defaultNS string) string {
	t.Helper()
	content := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: %s
clusters:
- name: test-cluster
  cluster:
    server: %s
contexts:
- name: %s
  context:
    cluster: test-cluster
    user: test-user
    namespace: %s
users:
- name: test-user
  user:
    token: synthetic-local-test-token
`, contextName, serverURL, contextName, defaultNS)
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}
	return path
}

func parseToolResult(t *testing.T, frame rpcFrame) toolCallResult {
	t.Helper()
	if frame.Error != nil {
		t.Fatalf("unexpected JSON-RPC error: %+v", frame.Error)
	}
	var res toolCallResult
	if err := json.Unmarshal(frame.Result, &res); err != nil {
		t.Fatalf("decode tool result %s: %v", string(frame.Result), err)
	}
	return res
}

func TestFailClosedStartup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, kubixBin, "mcp")
	cmd.Stdin = strings.NewReader("")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		t.Fatalf("expected kubix mcp with no flags to fail closed, but it exited 0 (stdout=%q stderr=%q)", stdout.String(), stderr.String())
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("expected exit code 2, got err=%v (stderr=%q)", err, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected 0 bytes on stdout on fail-closed startup, got %d bytes: %q", stdout.Len(), stdout.String())
	}
	if !strings.Contains(stderr.String(), "--context") {
		t.Fatalf("expected --context guidance on stderr, got %q", stderr.String())
	}
}

func TestUnknownFlagWritesZeroBytesToStdout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, kubixBin, "mcp", "--bogus")
	cmd.Stdin = strings.NewReader("")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		t.Fatalf("expected kubix mcp --bogus to exit non-zero, got 0 (stdout=%q stderr=%q)", stdout.String(), stderr.String())
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("expected exit code 2, got err=%v (stderr=%q)", err, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected 0 bytes on stdout for unknown flag, got %d bytes: %q", stdout.Len(), stdout.String())
	}
	if !strings.Contains(stderr.String(), "bogus") {
		t.Fatalf("expected unknown flag error on stderr, got %q", stderr.String())
	}
}

func TestProtocolFramingNotificationsAndIDRoundTrip(t *testing.T) {
	// Part 1: Verify initialize + notifications/initialized followed by EOF emits
	// strictly 1 response line and 0 stray bytes (no startup logs, no null frames).
	t.Run("notifications-emit-zero-bytes", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		input := strings.Join([]string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"conformance","version":"1.0"}}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","id":null,"method":"notifications/initialized"}`,
		}, "\n") + "\n"

		cmd := exec.CommandContext(ctx, kubixBin, "mcp", "--demo")
		cmd.Stdin = strings.NewReader(input)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("kubix mcp --demo failed: %v (stderr=%s)", err, stderr.String())
		}

		raw := stdout.Bytes()
		lines := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
		if len(lines) != 1 {
			t.Fatalf("expected strictly 1 stdout frame (initialize only; notifications must emit 0 bytes), got %d:\n%s", len(lines), string(raw))
		}
		var frame rpcFrame
		if err := json.Unmarshal(lines[0], &frame); err != nil {
			t.Fatalf("invalid initialize JSON-RPC frame %q: %v", string(lines[0]), err)
		}
		if string(frame.ID) != "1" || frame.Error != nil {
			t.Fatalf("unexpected initialize frame: %+v", frame)
		}
		var initRes map[string]any
		if err := json.Unmarshal(frame.Result, &initRes); err != nil {
			t.Fatalf("invalid initialize result: %v", err)
		}
		if initRes["protocolVersion"] != "2025-06-18" {
			t.Fatalf("unexpected protocolVersion: %v", initRes["protocolVersion"])
		}
		serverInfo, _ := initRes["serverInfo"].(map[string]any)
		if serverInfo["name"] != "kubix" {
			t.Fatalf("unexpected serverInfo: %+v", serverInfo)
		}
	})

	// Part 2: Live interactive pipe test verifying both integer and string JSON-RPC
	// id values round-trip accurately with zero stray notification frames between them.
	t.Run("string-and-integer-ids", func(t *testing.T) {
		p := startMCPBinary(t, "mcp", "--demo")

		p.mustSendRaw(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
		initFrame, _ := p.readFrame(t)
		if string(initFrame.ID) != "1" || initFrame.Error != nil {
			t.Fatalf("initialize failed: %+v", initFrame)
		}

		p.mustSendRaw(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

		idCases := []string{
			`0`,
			`42`,
			`9007199254740991`,
			`"req-alpha"`,
			`"123"`,
			`"id with spaces"`,
		}
		for _, wantID := range idCases {
			p.mustSendRaw(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"ping"}`, wantID))
			frame, raw := p.readFrame(t)
			if frame.Error != nil {
				t.Fatalf("ping for id=%s returned error: %+v", wantID, frame.Error)
			}
			if string(frame.ID) != wantID {
				t.Fatalf("id round-trip mismatch: sent %s, got %s (frame=%s)", wantID, string(frame.ID), raw)
			}
		}

		if err := p.closeAndWait(t); err != nil {
			t.Fatalf("expected clean exit on stdin close, got %v (stderr=%s)", err, p.stderr.String())
		}
	})
}

func TestToolsListConsistentAcrossRepeatedCalls(t *testing.T) {
	p := startMCPBinary(t, "mcp", "--demo")

	p.mustSendRaw(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = p.readFrame(t)
	p.mustSendRaw(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	wantTools := map[string]bool{
		"kubix_collect_bundle": true,
		"kubix_read_citation":  true,
		"kubix_list_resources": true,
		"kubix_get_resource":   true,
		"kubix_pod_logs":       true,
	}

	var baseline string
	for i := 1; i <= 5; i++ {
		p.mustSendRaw(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":"list-%d","method":"tools/list"}`, i))
		frame, _ := p.readFrame(t)
		if frame.Error != nil {
			t.Fatalf("tools/list call %d failed: %+v", i, frame.Error)
		}
		if string(frame.ID) != fmt.Sprintf(`"list-%d"`, i) {
			t.Fatalf("tools/list call %d id mismatch: %s", i, string(frame.ID))
		}
		var payload struct {
			Tools []struct {
				Name        string         `json:"name"`
				Description string         `json:"description"`
				Annotations map[string]any `json:"annotations"`
				InputSchema map[string]any `json:"inputSchema"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(frame.Result, &payload); err != nil {
			t.Fatalf("tools/list call %d invalid JSON: %v", i, err)
		}
		if len(payload.Tools) != len(wantTools) {
			t.Fatalf("tools/list call %d returned %d tools, want %d", i, len(payload.Tools), len(wantTools))
		}
		seen := make(map[string]bool, len(payload.Tools))
		for _, tool := range payload.Tools {
			if !wantTools[tool.Name] {
				t.Fatalf("unexpected tool %q in tools/list", tool.Name)
			}
			if seen[tool.Name] {
				t.Fatalf("duplicate tool %q in tools/list", tool.Name)
			}
			seen[tool.Name] = true
			if strings.TrimSpace(tool.Description) == "" {
				t.Fatalf("tool %q has empty description", tool.Name)
			}
			if tool.Annotations["readOnlyHint"] != true || tool.Annotations["destructiveHint"] != false {
				t.Fatalf("tool %q missing read-only annotations: %+v", tool.Name, tool.Annotations)
			}
			if tool.InputSchema["type"] != "object" || tool.InputSchema["additionalProperties"] != false {
				t.Fatalf("tool %q invalid inputSchema: %+v", tool.Name, tool.InputSchema)
			}
		}
		if baseline == "" {
			baseline = string(frame.Result)
		} else if string(frame.Result) != baseline {
			t.Fatalf("tools/list call %d diverged from baseline:\ngot:  %s\nwant: %s", i, string(frame.Result), baseline)
		}
	}

	if err := p.closeAndWait(t); err != nil {
		t.Fatalf("clean exit failed: %v", err)
	}
}

func TestPinnedNamespaceScopeRejectsOutOfScopeIncludingNodes(t *testing.T) {
	const pinnedNS = "payments"
	var apiHits atomic.Int32
	ts := metav1.NewTime(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))

	pod := &corev1.Pod{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{Name: "api-0", Namespace: pinnedNS, UID: "uid-api-0", CreationTimestamp: ts},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "app:v1"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "api", Ready: true}}},
	}
	node := &corev1.Node{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "uid-worker-1", CreationTimestamp: ts},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/namespaces/" + pinnedNS + "/pods":
			_ = json.NewEncoder(w).Encode(&corev1.PodList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"}, Items: []corev1.Pod{*pod}})
		case "/api/v1/namespaces/" + pinnedNS + "/pods/" + pod.Name:
			_ = json.NewEncoder(w).Encode(pod)
		case "/apis/apps/v1/namespaces/" + pinnedNS + "/deployments":
			_ = json.NewEncoder(w).Encode(&appsv1.DeploymentList{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "DeploymentList"}})
		case "/apis/batch/v1/namespaces/" + pinnedNS + "/jobs":
			_ = json.NewEncoder(w).Encode(&batchv1.JobList{TypeMeta: metav1.TypeMeta{APIVersion: "batch/v1", Kind: "JobList"}})
		case "/api/v1/namespaces/" + pinnedNS + "/services":
			_ = json.NewEncoder(w).Encode(&corev1.ServiceList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceList"}})
		case "/apis/discovery.k8s.io/v1/namespaces/" + pinnedNS + "/endpointslices":
			_ = json.NewEncoder(w).Encode(&discoveryv1.EndpointSliceList{TypeMeta: metav1.TypeMeta{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSliceList"}})
		case "/api/v1/namespaces/" + pinnedNS + "/events":
			_ = json.NewEncoder(w).Encode(&corev1.EventList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "EventList"}})
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(&corev1.NodeList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"}, Items: []corev1.Node{*node}})
		case "/api/v1/nodes/" + node.Name:
			_ = json.NewEncoder(w).Encode(node)
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(metav1.Status{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}, Status: "Failure", Code: 404, Message: "not found"})
		}
	}))
	defer srv.Close()

	kubeconfigPath := writeTestKubeconfig(t, srv.URL, "pinned-ctx", "default")
	p := startMCPBinary(t, "mcp", "--kubeconfig", kubeconfigPath, "--context", "pinned-ctx", "-n", pinnedNS)

	p.mustSendRaw(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = p.readFrame(t)
	p.mustSendRaw(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	outOfScopeCalls := []struct {
		desc string
		tool string
		args map[string]any
	}{
		{"list pods out-of-scope", "kubix_list_resources", map[string]any{"kind": "pods", "namespace": "kube-system"}},
		{"list deployments out-of-scope", "kubix_list_resources", map[string]any{"kind": "deployments", "namespace": "kube-system"}},
		{"list services out-of-scope", "kubix_list_resources", map[string]any{"kind": "services", "namespace": "kube-system"}},
		{"list events out-of-scope", "kubix_list_resources", map[string]any{"kind": "events", "namespace": "kube-system"}},
		{"list jobs out-of-scope", "kubix_list_resources", map[string]any{"kind": "jobs", "namespace": "kube-system"}},
		{"list endpointslices out-of-scope", "kubix_list_resources", map[string]any{"kind": "endpointslices", "namespace": "kube-system"}},
		{"get pod out-of-scope", "kubix_get_resource", map[string]any{"kind": "pods", "name": "api-0", "namespace": "kube-system"}},
		{"pod logs out-of-scope", "kubix_pod_logs", map[string]any{"pod": "api-0", "namespace": "kube-system"}},
		{"collect pod out-of-scope", "kubix_collect_bundle", map[string]any{"kind": "pod", "name": "api-0", "namespace": "kube-system"}},
		{"collect namespace by name out-of-scope", "kubix_collect_bundle", map[string]any{"kind": "namespace", "name": "kube-system"}},
		{"collect namespace by namespace out-of-scope", "kubix_collect_bundle", map[string]any{"kind": "namespace", "namespace": "kube-system"}},
		{"list nodes with out-of-scope namespace", "kubix_list_resources", map[string]any{"kind": "nodes", "namespace": "kube-system"}},
		{"get node with out-of-scope namespace", "kubix_get_resource", map[string]any{"kind": "nodes", "name": "worker-1", "namespace": "kube-system"}},
		{"collect node with out-of-scope namespace", "kubix_collect_bundle", map[string]any{"kind": "node", "name": "worker-1", "namespace": "kube-system"}},
	}

	for i, tc := range outOfScopeCalls {
		reqBytes, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      fmt.Sprintf("oos-%d", i),
			"method":  "tools/call",
			"params":  map[string]any{"name": tc.tool, "arguments": tc.args},
		})
		p.mustSendRaw(t, string(reqBytes))
		frame, _ := p.readFrame(t)
		res := parseToolResult(t, frame)
		if !res.IsError {
			t.Errorf("%s: expected isError=true, got isError=false (content=%+v)", tc.desc, res.Content)
		}
	}

	if hits := apiHits.Load(); hits != 0 {
		t.Errorf("out-of-scope calls must fail closed before calling Kubernetes API, got %d API hits", hits)
	}

	// Confirm in-scope calls still work cleanly (omitted namespace and explicit pinned namespace).
	inScopeCalls := []struct {
		desc string
		tool string
		args map[string]any
	}{
		{"list pods pinned default", "kubix_list_resources", map[string]any{"kind": "pods"}},
		{"list pods explicit pinned", "kubix_list_resources", map[string]any{"kind": "pods", "namespace": pinnedNS}},
		{"list nodes omitted namespace", "kubix_list_resources", map[string]any{"kind": "nodes"}},
		{"list nodes explicit pinned", "kubix_list_resources", map[string]any{"kind": "nodes", "namespace": pinnedNS}},
		{"collect namespace pinned default", "kubix_collect_bundle", map[string]any{"kind": "namespace"}},
	}
	for i, tc := range inScopeCalls {
		reqBytes, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      fmt.Sprintf("ok-%d", i),
			"method":  "tools/call",
			"params":  map[string]any{"name": tc.tool, "arguments": tc.args},
		})
		p.mustSendRaw(t, string(reqBytes))
		frame, _ := p.readFrame(t)
		res := parseToolResult(t, frame)
		if res.IsError {
			t.Errorf("%s: expected isError=false, got error: %+v", tc.desc, res.Content)
		}
	}

	if err := p.closeAndWait(t); err != nil {
		t.Fatalf("clean exit failed: %v", err)
	}
}

// TestPipelinedBurstToolRequestsNoInterleavingOrDeadlock verifies pipelined stdio
// burst framing against the compiled binary: Server.Serve processes stdin frames
// sequentially, so blasting a multi-request burst while reading stdout concurrently
// exercises pipe buffering, newline framing, and ID matching without interleaving,
// frame corruption, or deadlock. Direct concurrent handleRequest synchronization
// (s.gate / s.storeMu) is covered in internal/mcp/server_test.go.
func TestPipelinedBurstToolRequestsNoInterleavingOrDeadlock(t *testing.T) {
	p := startMCPBinary(t, "mcp", "--demo")

	p.mustSendRaw(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = p.readFrame(t)
	p.mustSendRaw(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	const totalRequests = 12
	type received struct {
		frame rpcFrame
		err   error
	}
	gotCh := make(chan received, totalRequests)

	// Concurrently read stdout frames while worker goroutines pipeline a burst onto stdin.
	go func() {
		for i := 0; i < totalRequests; i++ {
			line, err := p.stdout.ReadString('\n')
			if err != nil {
				gotCh <- received{err: fmt.Errorf("read stdout #%d: %w", i, err)}
				return
			}
			var frame rpcFrame
			if err := json.Unmarshal([]byte(strings.TrimRight(line, "\r\n")), &frame); err != nil {
				gotCh <- received{err: fmt.Errorf("corrupted/interleaved frame #%d (%q): %w", i, line, err)}
				return
			}
			gotCh <- received{frame: frame}
		}
	}()

	var wg sync.WaitGroup
	sendErrCh := make(chan error, totalRequests)
	expectedIDs := make(map[string]bool, totalRequests)
	for i := 0; i < totalRequests; i++ {
		idJSON := fmt.Sprintf(`"burst-%02d"`, i)
		if i%2 == 1 {
			idJSON = fmt.Sprintf(`%d`, 1000+i)
		}
		expectedIDs[idJSON] = true

		wg.Add(1)
		go func(idx int, idRaw string) {
			defer wg.Done()
			var req string
			switch idx % 4 {
			case 0:
				req = fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"kubix_list_resources","arguments":{"kind":"pods"}}}`, idRaw)
			case 1:
				req = fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"pod","name":"checkout-7d9b6-x2k9p","format":"md"}}}`, idRaw)
			case 2:
				req = fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"kubix_get_resource","arguments":{"kind":"deployments","name":"checkout"}}}`, idRaw)
			default:
				req = fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"kubix_pod_logs","arguments":{"pod":"checkout-7d9b6-x2k9p","container":"checkout"}}}`, idRaw)
			}
			if err := p.sendRaw(req); err != nil {
				sendErrCh <- err
			}
		}(i, idJSON)
	}
	wg.Wait()
	close(sendErrCh)
	for err := range sendErrCh {
		t.Fatalf("pipelined request write failed: %v", err)
	}

	seen := make(map[string]bool, totalRequests)
	timeout := time.After(15 * time.Second)
	for i := 0; i < totalRequests; i++ {
		select {
		case item := <-gotCh:
			if item.err != nil {
				t.Fatal(item.err)
			}
			if item.frame.JSONRPC != "2.0" || item.frame.Error != nil {
				t.Fatalf("unexpected frame error: %+v", item.frame)
			}
			idStr := string(item.frame.ID)
			if !expectedIDs[idStr] {
				t.Fatalf("unexpected response id %s", idStr)
			}
			if seen[idStr] {
				t.Fatalf("duplicate response id %s", idStr)
			}
			seen[idStr] = true
			res := parseToolResult(t, item.frame)
			if res.IsError || len(res.Content) == 0 {
				t.Fatalf("pipelined request %s returned tool error: %+v", idStr, res)
			}
		case <-timeout:
			t.Fatalf("timed out waiting for pipelined responses (received %d/%d)", len(seen), totalRequests)
		}
	}

	if err := p.closeAndWait(t); err != nil {
		t.Fatalf("clean exit failed: %v", err)
	}
}

func TestOversizedToolResponseBoundedAndValidUTF8(t *testing.T) {
	const (
		pinnedNS         = "scale"
		maxResponseBytes = 65536
	)
	ts := metav1.NewTime(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))

	// Build 100 Pods containing dense multi-byte UTF-8 text so kubix_list_resources
	// easily exceeds 64 KiB and tests rune-safe truncation right across the budget boundary.
	pods := make([]corev1.Pod, 0, 100)
	multiByteMsg := strings.Repeat("状態異常·再起動中—🚀 ", 25)
	for i := 0; i < 100; i++ {
		name := fmt.Sprintf("worker-%03d", i)
		pods = append(pods, corev1.Pod{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: pinnedNS, UID: types.UID("uid-" + name), CreationTimestamp: ts, Labels: map[string]string{"app": "worker", "shard": fmt.Sprintf("s-%03d", i)}},
			Spec:       corev1.PodSpec{NodeName: "node-scale-01", Containers: []corev1.Container{{Name: "worker", Image: "registry.example.internal/worker:1.2.3"}}},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: "worker", Ready: false, RestartCount: int32(i + 1), ContainerID: "containerd://worker-" + name,
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: multiByteMsg}},
				}},
			},
		})
	}

	// Also build an oversized namespace bundle fixture (100 unhealthy pods + 30 warning events)
	// so kubix_collect_bundle(format="json") also exceeds 64 KiB.
	bigEvents := make([]corev1.Event, 0, 30)
	for i := 0; i < 30; i++ {
		bigEvents = append(bigEvents, corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Name: fmt.Sprintf("ev-%02d", i), Namespace: pinnedNS, UID: types.UID(fmt.Sprintf("uid-ev-%02d", i)), CreationTimestamp: ts},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "worker-000", Namespace: pinnedNS, UID: "uid-worker-000"},
			Type:           "Warning",
			Reason:         "BackOff",
			Message:        strings.Repeat("再起動ループ発生·詳細ログ ", 30),
			LastTimestamp:  ts,
		})
	}

	var disableReads atomic.Bool
	var readsAfterDisable atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if disableReads.Load() {
			readsAfterDisable.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/namespaces/" + pinnedNS + "/pods":
			_ = json.NewEncoder(w).Encode(&corev1.PodList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
				Items:    pods,
			})
		case "/apis/apps/v1/namespaces/" + pinnedNS + "/deployments":
			_ = json.NewEncoder(w).Encode(&appsv1.DeploymentList{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "DeploymentList"}})
		case "/api/v1/namespaces/" + pinnedNS + "/services":
			_ = json.NewEncoder(w).Encode(&corev1.ServiceList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceList"}})
		case "/api/v1/namespaces/" + pinnedNS + "/events":
			_ = json.NewEncoder(w).Encode(&corev1.EventList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "EventList"},
				Items:    bigEvents,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(metav1.Status{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}, Status: "Failure", Code: 404})
		}
	}))
	defer srv.Close()

	kubeconfigPath := writeTestKubeconfig(t, srv.URL, "scale-ctx", pinnedNS)
	p := startMCPBinary(t, "mcp", "--kubeconfig", kubeconfigPath, "--context", "scale-ctx", "-n", pinnedNS)

	p.mustSendRaw(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = p.readFrame(t)
	p.mustSendRaw(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	decodeInnerJSON := func(name, text string) map[string]any {
		t.Helper()
		if len(text) > maxResponseBytes {
			t.Fatalf("%s exceeded 65536-byte total budget: got %d bytes", name, len(text))
		}
		if !utf8.ValidString(text) {
			t.Fatalf("%s oversized response is not valid UTF-8", name)
		}
		if strings.ContainsRune(text, '\ufffd') {
			t.Fatalf("%s oversized response split a multi-byte UTF-8 rune into U+FFFD", name)
		}
		var env map[string]any
		if err := json.Unmarshal([]byte(text), &env); err != nil {
			t.Fatalf("%s returned invalid inner JSON (%v); len=%d tail=%q", name, err, len(text), text[max(0, len(text)-120):])
		}
		return env
	}

	// 1. Oversized kubix_list_resources must return valid JSON reduced by whole items.
	p.mustSendRaw(t, `{"jsonrpc":"2.0","id":"big-list","method":"tools/call","params":{"name":"kubix_list_resources","arguments":{"kind":"pods","limit":100}}}`)
	listFrame, _ := p.readFrame(t)
	listRes := parseToolResult(t, listFrame)
	if listRes.IsError || len(listRes.Content) != 1 {
		t.Fatalf("kubix_list_resources failed: %+v", listRes)
	}
	listEnv := decodeInnerJSON("kubix_list_resources", listRes.Content[0].Text)
	if listEnv["truncated"] != true {
		t.Fatalf("kubix_list_resources expected truncated=true, got %+v", listEnv["truncated"])
	}
	listItems, ok := listEnv["resources"].([]any)
	if !ok || len(listItems) == 0 || len(listItems) >= 100 {
		t.Fatalf("kubix_list_resources expected whole-item reduced resources (0 < len < 100), got %d", len(listItems))
	}
	if listEnv["returned_resources"] == nil || listEnv["omitted_resources"] == nil {
		t.Fatalf("kubix_list_resources missing returned/omitted counts: %+v", listEnv)
	}

	// 2. Oversized kubix_collect_bundle(format="md", verbose=true) must keep a valid JSON envelope.
	p.mustSendRaw(t, `{"jsonrpc":"2.0","id":"big-bundle-md","method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"namespace","format":"md","verbose":true}}}`)
	mdFrame, _ := p.readFrame(t)
	mdRes := parseToolResult(t, mdFrame)
	if mdRes.IsError || len(mdRes.Content) != 1 {
		t.Fatalf("kubix_collect_bundle(md) failed: %+v", mdRes)
	}
	mdEnv := decodeInnerJSON("kubix_collect_bundle(md)", mdRes.Content[0].Text)
	if mdEnv["schema_version"] != "kubix.bundle/v1" || mdEnv["untrusted_cluster_data"] != true {
		t.Fatalf("kubix_collect_bundle(md) missing schema or trust metadata: %+v", mdEnv)
	}
	if mdText, ok := mdEnv["markdown"].(string); !ok || mdText == "" {
		t.Fatalf("kubix_collect_bundle(md) missing markdown field")
	}

	// 3. Oversized kubix_collect_bundle(format="json") returns compact valid JSON envelope
	// with real citation_ids while retaining full capture in session cache.
	p.mustSendRaw(t, `{"jsonrpc":"2.0","id":"big-bundle","method":"tools/call","params":{"name":"kubix_collect_bundle","arguments":{"kind":"namespace","format":"json"}}}`)
	bundleFrame, _ := p.readFrame(t)
	bundleRes := parseToolResult(t, bundleFrame)
	if bundleRes.IsError || len(bundleRes.Content) != 1 {
		t.Fatalf("kubix_collect_bundle(json) failed: %+v", bundleRes)
	}
	bundleEnv := decodeInnerJSON("kubix_collect_bundle(json)", bundleRes.Content[0].Text)
	if bundleEnv["truncated"] != true {
		t.Fatalf("kubix_collect_bundle(json) expected truncated=true, got %+v", bundleEnv["truncated"])
	}
	invID, _ := bundleEnv["investigation_id"].(string)
	if invID == "" || bundleEnv["schema_version"] != "kubix.bundle/v1" || bundleEnv["untrusted_cluster_data"] != true {
		t.Fatalf("kubix_collect_bundle(json) missing compact envelope metadata: %+v", bundleEnv)
	}
	if _, ok := bundleEnv["coverage"].(map[string]any); !ok {
		t.Fatalf("kubix_collect_bundle(json) missing coverage metadata: %+v", bundleEnv)
	}
	citIDs, ok := bundleEnv["citation_ids"].([]any)
	if !ok || len(citIDs) == 0 {
		t.Fatalf("kubix_collect_bundle(json) missing advertised citation_ids: %+v", bundleEnv)
	}
	advertisedCID, _ := citIDs[0].(string)
	if advertisedCID == "" {
		t.Fatalf("first advertised citation_id was empty: %+v", citIDs)
	}

	// 4. Disable ALL backend reads and resolve the advertised citation via kubix_read_citation.
	disableReads.Store(true)
	readReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "read-cached-cit",
		"method":  "tools/call",
		"params": map[string]any{
			"name": "kubix_read_citation",
			"arguments": map[string]any{
				"investigation_id": invID,
				"citation_id":      advertisedCID,
			},
		},
	})
	p.mustSendRaw(t, string(readReq))
	citFrame, _ := p.readFrame(t)
	citRes := parseToolResult(t, citFrame)
	if citRes.IsError || len(citRes.Content) != 1 {
		t.Fatalf("kubix_read_citation(%s) failed after disabling backend: %+v", advertisedCID, citRes)
	}
	if got := readsAfterDisable.Load(); got != 0 {
		t.Fatalf("kubix_read_citation performed %d live backend reads, want 0", got)
	}
	citEnv := decodeInnerJSON("kubix_read_citation", citRes.Content[0].Text)
	if citEnv["investigation_id"] != invID {
		t.Fatalf("kubix_read_citation investigation_id changed: got %v want %s", citEnv["investigation_id"], invID)
	}
	if citEnv["excerpt"] == nil {
		t.Fatalf("kubix_read_citation returned nil excerpt: %+v", citEnv)
	}
	excerptJSON, _ := json.Marshal(citEnv["excerpt"])
	if !strings.Contains(string(excerptJSON), "worker-000") && !strings.Contains(string(excerptJSON), "100") && !strings.Contains(string(excerptJSON), "CrashLoopBackOff") {
		t.Fatalf("kubix_read_citation excerpt did not contain original captured fixture data: %s", excerptJSON)
	}

	if err := p.closeAndWait(t); err != nil {
		t.Fatalf("clean exit failed: %v", err)
	}
}

func TestCloseStdinCausesCleanExit(t *testing.T) {
	p := startMCPBinary(t, "mcp", "--demo")

	p.mustSendRaw(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	frame, _ := p.readFrame(t)
	if frame.Error != nil || string(frame.ID) != "1" {
		t.Fatalf("initialize failed: %+v", frame)
	}
	p.mustSendRaw(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	p.mustSendRaw(t, `{"jsonrpc":"2.0","id":"pre-eof","method":"ping"}`)
	pingFrame, _ := p.readFrame(t)
	if pingFrame.Error != nil || string(pingFrame.ID) != `"pre-eof"` {
		t.Fatalf("ping failed: %+v", pingFrame)
	}

	if err := p.closeAndWait(t); err != nil {
		t.Fatalf("expected clean exit code 0 after stdin close, got %v (stderr=%s)", err, p.stderr.String())
	}
}
