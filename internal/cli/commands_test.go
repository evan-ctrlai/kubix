package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/core"
)

func TestCollectDemoMarkdownAndJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"collect", "--demo", "pod/checkout-7d9b6-x2k9p", "-q"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("collect demo pod exited %d: stderr=%s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected quiet stderr, got %q", stderr.String())
	}
	md := stdout.String()
	for _, want := range []string{"Kubix Incident Bundle", "checkout-7d9b6-x2k9p", "DATABASE_URL", "Best-effort redaction"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown bundle missing %q:\n%s", want, md)
		}
	}

	// Flags after positional target + JSON output + file output.
	outFile := filepath.Join(t.TempDir(), "bundle.json")
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"collect", "deploy/checkout", "--demo", "--format", "json", "--out", outFile}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("collect demo deploy exited %d: stderr=%s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout when --out is set, got %q", stdout.String())
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var parsed bundle.Bundle
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid bundle JSON: %v\n%s", err, string(raw))
	}
	if parsed.SchemaVersion != bundle.SchemaVersion || parsed.Target.Kind != "deployments" || parsed.Target.Name != "checkout" {
		t.Fatalf("unexpected bundle metadata: %+v", parsed)
	}
}

func TestCollectDemoNamespaceAndServiceAndVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"collect", "--demo", "-o", "md", "-q"}, &stdout, &stderr); code != 0 {
		t.Fatalf("namespace collect exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Namespace incident snapshot") {
		t.Fatalf("expected namespace snapshot:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"collect", "--demo", "svc", "checkout", "-q"}, &stdout, &stderr); code != 0 {
		t.Fatalf("two-arg service collect exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Service routing investigation") {
		t.Fatalf("expected service investigation:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"collect", "--demo", "-n", "demo", "node/demo-worker-1", "-q"}, &stdout, &stderr); code != 0 {
		t.Fatalf("node collect with -n flag failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Node health investigation") {
		t.Fatalf("expected node investigation output:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"version"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), Version) {
		t.Fatalf("version subcommand failed: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
}

func TestCollectUsageErrorsAndAskDemo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"collect", "--demo", "secret/my-secret"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for unsupported kind secret, got %d (%s)", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"collect", "--demo", "deploy/checkout", "--container", "app"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for --container on deployment, got %d", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"collect", "--demo", "pod/does-not-exist", "-q"}, &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit 1 for missing demo pod, got %d", code)
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"ask", "--demo", "--no-model", "--format", "json", "why is checkout restarting?", "-q"}, &stdout, &stderr); code != 0 {
		t.Fatalf("ask demo exited %d: %s", code, stderr.String())
	}
	var askResp map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &askResp); err != nil {
		t.Fatalf("invalid ask JSON: %v\n%s", err, stdout.String())
	}
	if !strings.Contains(askResp["answer"].(string), "DATABASE_URL") {
		t.Fatalf("unexpected ask response: %+v", askResp)
	}
}

func TestAskMissingExplicitTarget(t *testing.T) {
	const question = "is this pod healthy?"
	args := []string{"ask", "--demo", "--target", "pod/does-not-exist", "--format", "json"}
	for _, q := range []string{question, "show status", "why is checkout restarting?"} {
		t.Run(q, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(append(args, "--no-model", q), &stdout, &stderr)
			var got struct {
				Target    core.ResourceRef
				Outcome   core.OperationOutcome
				Resources []core.Resource
			}
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("invalid JSON: %v (stderr=%s)", err, stderr.String())
			}
			if code != 1 || got.Outcome.Usable || got.Outcome.Status != core.StatusFailed || len(got.Outcome.Gaps) == 0 {
				t.Errorf("exit=%d outcome=%+v stderr=%s", code, got.Outcome, stderr.String())
			}
			if got.Target.Name != "does-not-exist" || len(got.Resources) != 0 || strings.Contains(stdout.String(), "checkout-7d9b6-x2k9p") || strings.Contains(stdout.String(), "DATABASE_URL") {
				t.Errorf("substituted evidence for %+v (%d resources)", got.Target, len(got.Resources))
			}
		})
	}
	t.Run("preserve output file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "answer.json")
		if err := os.WriteFile(path, []byte("previous answer"), 0600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := Run(append(args, "--no-model", "--out", path, question), &stdout, &stderr)
		got, err := os.ReadFile(path)
		if err != nil || code != 1 || stdout.Len() != 0 || string(got) != "previous answer" {
			t.Fatalf("exit=%d stdout=%d preserved=%t err=%v", code, stdout.Len(), string(got) == "previous answer", err)
		}
	})
	t.Run("skip configured model", func(t *testing.T) {
		t.Setenv("KUBIX_MODEL_API_KEY", "")
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			http.Error(w, "unexpected model call", http.StatusInternalServerError)
		}))
		defer srv.Close()
		var stdout, stderr bytes.Buffer
		code := Run(append(args, "--model-url", srv.URL, "--model", "test", question), &stdout, &stderr)
		if code != 1 || calls.Load() != 0 || !strings.Contains(stdout.String(), "Resource not found") {
			t.Fatalf("exit=%d calls=%d stderr=%s", code, calls.Load(), stderr.String())
		}
	})
}

func TestAskExplicitTargetWithoutPronoun(t *testing.T) {
	for _, target := range []string{"pod/catalog-5c8f7-m4q2n", "deploy/catalog", "node/demo-worker-1"} {
		var stdout, stderr bytes.Buffer
		code := Run([]string{"ask", "--demo", "--no-model", "--target", target, "show status"}, &stdout, &stderr)
		_, name, _ := strings.Cut(target, "/")
		if code != 0 || !strings.Contains(stdout.String(), name) || strings.Contains(stdout.String(), "checkout") {
			t.Fatalf("target=%s exit=%d stdout=%q stderr=%q", target, code, stdout.String(), stderr.String())
		}
	}
}

func TestAskTargetPinsModelFollowUps(t *testing.T) {
	t.Setenv("KUBIX_MODEL_API_KEY", "")
	const catalog = "pod/catalog-5c8f7-m4q2n"
	const checkout = `{"namespace":"demo","pod":"checkout-7d9b6-x2k9p"}`
	const logs = `{"namespace":"demo","pod":"worker","container":"app"}`
	for _, tc := range []struct {
		name, target, tool, arguments string
		followUpUIDs                  []string
		container                     string
		want                          core.OperationStatus
	}{
		{"redirect", catalog, "investigate_pod", checkout, nil, "", core.StatusFailed},
		{"different namespace", catalog, "investigate_pod", `{"namespace":"other","pod":"catalog-5c8f7-m4q2n"}`, nil, "", core.StatusFailed},
		{"non-Pod target", "deploy/catalog", "investigate_pod", checkout, nil, "", core.StatusFailed},
		{"replacement", "pod/worker", "get_pod_logs", logs, []string{"replacement", "replacement"}, "app", core.StatusFailed},
		{"container changed", "pod/worker", "get_pod_logs", logs, []string{"replacement"}, "replacement-only", core.StatusFailed},
		{"missing UID", "pod/worker", "get_pod_logs", logs, []string{""}, "app", core.StatusFailed},
		{"replaced during logs", "pod/worker", "get_pod_logs", logs, []string{"original", "replacement"}, "app", core.StatusFailed},
		{"changed before capture", "pod/worker", "investigate_pod", logs, []string{"replacement"}, "app", core.StatusFailed},
		{"changed during capture", "pod/worker", "investigate_pod", logs, []string{"original", "replacement"}, "app", core.StatusFailed},
		{"same UID", "pod/worker", "get_pod_logs", logs, []string{"original", "original"}, "app", core.StatusCompleted},
		{"denied", "pod/worker", "get_pod_logs", logs, []string{"denied"}, "app", core.StatusPartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls, gets, samples atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/chat/completions":
					body, _ := io.ReadAll(r.Body)
					if bytes.Contains(body, []byte("replacement-only")) || bytes.Contains(body, []byte("OTHER_INSTANCE")) {
						t.Error("replacement data reached model")
					}
					if calls.Add(1) == 1 {
						fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"read","type":"function","function":{"name":%q,"arguments":%q}}]}}]}`, tc.tool, tc.arguments)
						return
					}
					if tc.want == core.StatusCompleted && !bytes.Contains(body, []byte("ORIGINAL_LOG")) {
						t.Error("verified logs missing from model input")
					}
					fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"Pod evidence [R1]."}}]}`)
				case "/api/v1/namespaces/demo/pods/worker":
					uid, container := "original", "app"
					if n := int(gets.Add(1)) - 2; n >= 0 {
						if n >= len(tc.followUpUIDs) {
							t.Error("unexpected extra Pod GET")
							http.NotFound(w, r)
							return
						}
						uid, container = tc.followUpUIDs[n], tc.container
						if uid == "denied" {
							w.WriteHeader(http.StatusForbidden)
							fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`)
							return
						}
					}
					fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"demo","name":"worker","uid":%q},"spec":{"containers":[{"name":%q}]}}`, uid, container)
				case "/api/v1/namespaces/demo/events":
					fmt.Fprint(w, `{"apiVersion":"v1","kind":"EventList","items":[]}`)
				case "/api/v1/namespaces/demo/pods/worker/log":
					samples.Add(1)
					if tc.want == core.StatusCompleted {
						fmt.Fprint(w, "ORIGINAL_LOG")
					} else {
						fmt.Fprint(w, "OTHER_INSTANCE")
					}
				default:
					t.Errorf("unexpected request %s", r.URL)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			args := []string{"ask", "--model-url", srv.URL, "--model", "test", "--target", tc.target, "--format", "json"}
			if tc.followUpUIDs != nil {
				path := filepath.Join(t.TempDir(), "config")
				config := fmt.Sprintf(`{"apiVersion":"v1","kind":"Config","current-context":"test","contexts":[{"name":"test","context":{"cluster":"local","namespace":"demo"}}],"clusters":[{"name":"local","cluster":{"server":%q}}]}`, srv.URL)
				if err := os.WriteFile(path, []byte(config), 0600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--kubeconfig", path, "--context", "test")
			} else {
				args = append(args, "--demo")
			}
			var stdout, stderr bytes.Buffer
			code := Run(append(args, "show status"), &stdout, &stderr)
			var got struct {
				Answer        string
				Outcome       core.OperationOutcome
				Investigation *core.Investigation
			}
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("exit=%d stderr=%s err=%v", code, stderr.String(), err)
			}
			if tc.followUpUIDs != nil && int(gets.Load()) != 1+len(tc.followUpUIDs) {
				t.Fatalf("expected prefetch followed by %v, got %d GETs", tc.followUpUIDs, gets.Load())
			}
			if tc.tool == "get_pod_logs" && int(samples.Load()) != len(tc.followUpUIDs)-1 {
				t.Fatalf("unexpected log reads: %d", samples.Load())
			}
			if tc.want != core.StatusFailed {
				if code != 0 || got.Outcome.Status != tc.want || !got.Outcome.Usable || !strings.Contains(got.Answer, "[R1]") || calls.Load() != 2 {
					t.Fatalf("grounded answer lost: exit=%d outcome=%+v answer=%s", code, got.Outcome, got.Answer)
				}
				return
			}
			if code != 1 || got.Outcome.Usable || got.Outcome.Status != core.StatusFailed || calls.Load() != 1 || got.Investigation != nil {
				t.Errorf("exit=%d status=%s usable=%t calls=%d", code, got.Outcome.Status, got.Outcome.Usable, calls.Load())
			}
			for _, forbidden := range []string{"OTHER_INSTANCE", "replacement-only", "checkout-7d9b6-x2k9p", "[R2]", `"uid": "replacement"`, "[E1]"} {
				if strings.Contains(stdout.String()+stderr.String(), forbidden) {
					t.Errorf("substituted evidence in output: %q", forbidden)
				}
			}
			calls.Store(0)
			gets.Store(0)
			out := filepath.Join(t.TempDir(), "answer.json")
			if err := os.WriteFile(out, []byte("previous"), 0600); err != nil {
				t.Fatal(err)
			}
			stdout.Reset()
			code = Run(append(args, "--out", out, "show status"), &stdout, &stderr)
			if data, err := os.ReadFile(out); err != nil || code != 1 || stdout.Len() != 0 || string(data) != "previous" {
				t.Errorf("exit=%d previous answer preserved=%t err=%v", code, string(data) == "previous", err)
			}
		})
	}
}

func TestAskExplicitNamespaceStaysInScope(t *testing.T) {
	args := []string{"ask", "--demo", "--no-model", "--target"}
	var stdout, stderr bytes.Buffer
	if code := Run(append(args, "ns/demo", "show status"), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Namespace incident snapshot") {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := Run(append(args, "ns/other", "show status"), &stdout, &stderr); code != 2 || stdout.Len() != 0 {
		t.Fatalf("out of scope: exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestMCPRequiresExplicitContextAndServesDemoStdio(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := RunWithIO([]string{"mcp"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 when --context omitted on kubix mcp, got %d (%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "--context") {
		t.Fatalf("expected --context guidance, got %q", stderr.String())
	}

	// End-to-end stdio JSON-RPC over --demo.
	stdout.Reset()
	stderr.Reset()
	rpcIn := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n"
	if code := RunWithIO([]string{"mcp", "--demo"}, strings.NewReader(rpcIn), &stdout, &stderr); code != 0 {
		t.Fatalf("kubix mcp --demo failed: code=%d stderr=%s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"name":"kubix"`) || !strings.Contains(lines[1], `"kubix_collect_bundle"`) {
		t.Fatalf("unexpected mcp stdio output:\n%s", stdout.String())
	}
}
