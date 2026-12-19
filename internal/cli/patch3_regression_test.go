package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/evan-ctrlai/kubix/internal/bundle"
	"github.com/evan-ctrlai/kubix/internal/config"
	"github.com/evan-ctrlai/kubix/internal/core"
	"github.com/evan-ctrlai/kubix/internal/demo"
	"github.com/evan-ctrlai/kubix/internal/kube"
)

func TestR12AskQuestionSanitizedConsistently(t *testing.T) {
	const rawSecret = "AKIAIOSFODNN7EXAMPLE"
	const rawPass = "super-secret-pass-987"

	newToolCallModelServer := func(t *testing.T) (*httptest.Server, *[]string) {
		t.Helper()
		var bodies []string
		turn := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(body))
			turn++
			w.Header().Set("Content-Type", "application/json")
			if turn%2 == 1 {
				_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"call-1","type":"function","function":{"name":"list_resources","arguments":"{\"kind\":\"pods\"}"}}]}}]}`)
				return
			}
			_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"Checked pods [R1]."}}]}`)
		}))
		t.Cleanup(srv.Close)
		return srv, &bodies
	}

	t.Run("usable question sanitizes model request, disk --out JSON, and stdout JSON with exit 0", func(t *testing.T) {
		srv, bodies := newToolCallModelServer(t)
		question := "benign-prefix \x1b[31m\x00 password=" + rawPass + " key=" + rawSecret + " " + strings.Repeat("日", 200)

		outPath := filepath.Join(t.TempDir(), "ask.json")
		var stdout, stderr bytes.Buffer
		opts := Options{
			Command:              "ask",
			Demo:                 true,
			Format:               "json",
			Quiet:                true,
			OutPath:              outPath,
			Args:                 []string{question},
			InvestigationTimeout: 10 * time.Second,
		}
		settings := config.DefaultModelSettings()
		settings.BaseURL = srv.URL
		settings.Model = "test-model"
		settings.Timeout = 5 * time.Second
		settings.InvestigationTimeout = 10 * time.Second

		if code := runAsk(context.Background(), opts, demo.New(), settings, &stdout, &stderr); code != 0 {
			t.Fatalf("runAsk(--out) expected exit 0, got %d (stderr=%q)", code, stderr.String())
		}
		if len(*bodies) < 2 || (*bodies)[0] == "" {
			t.Fatalf("model server was not called with a tool-call turn: calls=%d", len(*bodies))
		}
		reqBody := (*bodies)[0]
		if !strings.Contains(reqBody, "benign-prefix") || !strings.Contains(reqBody, "[REDACTED]") {
			t.Fatalf("captured model request missing benign prefix or redaction marker: %q", reqBody[:min(len(reqBody), 300)])
		}
		if strings.Contains(reqBody, rawSecret) || strings.Contains(reqBody, rawPass) || strings.Contains(reqBody, "\x1b") || strings.Contains(reqBody, `\u001b`) || strings.Contains(reqBody, `\u0000`) {
			t.Fatalf("raw secret or control char leaked to model request")
		}

		// Disk --out file MUST exist and carry the same sanitized question.
		diskBytes, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("expected --out disk file to be published on exit 0: %v", err)
		}
		diskStr := string(diskBytes)
		if strings.Contains(diskStr, rawSecret) || strings.Contains(diskStr, rawPass) || strings.Contains(diskStr, `\u001b`) || strings.Contains(diskStr, `\u0000`) {
			t.Fatalf("raw secret or control char leaked into ask JSON file: %q", diskStr[:min(len(diskStr), 300)])
		}
		var diskEnv map[string]any
		if err := json.Unmarshal(diskBytes, &diskEnv); err != nil {
			t.Fatalf("disk --out is not valid JSON: %v", err)
		}
		diskQ, _ := diskEnv["question"].(string)
		if !strings.Contains(diskQ, "benign-prefix") || !strings.Contains(diskQ, "[REDACTED]") {
			t.Fatalf("disk JSON question missing benign text or redaction: %q", diskQ[:min(len(diskQ), 200)])
		}

		// Stdout JSON mode must also exit 0 and match disk question identically.
		stdout.Reset()
		stderr.Reset()
		opts.OutPath = ""
		if code := runAsk(context.Background(), opts, demo.New(), settings, &stdout, &stderr); code != 0 {
			t.Fatalf("runAsk(stdout) expected exit 0, got %d (stderr=%q)", code, stderr.String())
		}
		outStr := stdout.String()
		if strings.Contains(outStr, rawSecret) || strings.Contains(outStr, rawPass) || strings.Contains(outStr, `\u001b`) || strings.Contains(outStr, `\u0000`) {
			t.Fatalf("raw secret or control char leaked into ask JSON stdout: %q", outStr[:min(len(outStr), 300)])
		}
		var stdoutEnv map[string]any
		if err := json.Unmarshal([]byte(outStr), &stdoutEnv); err != nil {
			t.Fatalf("stdout is not valid JSON: %v", err)
		}
		if stdoutEnv["question"] != diskQ {
			t.Fatalf("stdout and disk sanitized question diverged")
		}
	})

	t.Run("oversized >32000-rune multibyte question enforces 32000-rune cap cleanly", func(t *testing.T) {
		srv, bodies := newToolCallModelServer(t)
		// 2-byte UTF-8 rune keeps 32,000 runes (~64 KiB) within MaxContextChars so the
		// model request, --out file, and stdout JSON all execute end-to-end.
		oversized2Byte := "benign-prefix \x1b[31m\x00 password=" + rawPass + " key=" + rawSecret + " " + strings.Repeat("é", 33000)
		outPath := filepath.Join(t.TempDir(), "oversized.json")
		var stdout, stderr bytes.Buffer
		opts := Options{
			Command:              "ask",
			Demo:                 true,
			Format:               "json",
			Quiet:                true,
			OutPath:              outPath,
			Args:                 []string{oversized2Byte},
			InvestigationTimeout: 10 * time.Second,
		}
		settings := config.DefaultModelSettings()
		settings.BaseURL = srv.URL
		settings.Model = "test-model"
		settings.Timeout = 5 * time.Second
		settings.InvestigationTimeout = 10 * time.Second

		if code := runAsk(context.Background(), opts, demo.New(), settings, &stdout, &stderr); code != 0 {
			t.Fatalf("oversized 2-byte runAsk expected exit 0, got %d (stderr=%q)", code, stderr.String())
		}
		if len(*bodies) < 2 || (*bodies)[0] == "" {
			t.Fatalf("oversized 2-byte question did not reach model server")
		}
		if strings.Contains((*bodies)[0], rawSecret) || strings.Contains((*bodies)[0], rawPass) {
			t.Fatalf("raw secret leaked in oversized model request")
		}
		diskBytes, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("expected oversized ask JSON file on disk: %v", err)
		}
		var diskEnv map[string]any
		if err := json.Unmarshal(diskBytes, &diskEnv); err != nil {
			t.Fatalf("oversized disk JSON invalid: %v", err)
		}
		q, _ := diskEnv["question"].(string)
		if !utf8.ValidString(q) || !strings.Contains(q, "benign-prefix") || utf8.RuneCountInString(q) > 32000 {
			t.Fatalf("oversized 2-byte question violated bounds: valid=%v runes=%d", utf8.ValidString(q), utf8.RuneCountInString(q))
		}

		// Also verify 3-byte >32,000-rune input stays <= 32,000 runes and sanitized in stdout JSON.
		oversized3Byte := "benign-prefix password=" + rawPass + " " + strings.Repeat("日", 33000)
		stdout.Reset()
		stderr.Reset()
		opts.OutPath = ""
		opts.Args = []string{oversized3Byte}
		_ = runAsk(context.Background(), opts, demo.New(), settings, &stdout, &stderr)
		var env3 map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &env3); err != nil {
			t.Fatalf("3-byte oversized stdout JSON invalid: %v", err)
		}
		q3, _ := env3["question"].(string)
		if !utf8.ValidString(q3) || strings.Contains(q3, rawPass) || !strings.Contains(q3, "benign-prefix") || utf8.RuneCountInString(q3) > 32000 {
			t.Fatalf("oversized 3-byte question violated bounds/redaction: valid=%v runes=%d", utf8.ValidString(q3), utf8.RuneCountInString(q3))
		}
	})
}

type namespaceEventsBackend struct {
	*demo.Backend
	payload string
}

func (b namespaceEventsBackend) CollectInvestigation(_ context.Context, ref core.ResourceRef, _ string, _ func(string)) *core.Investigation {
	inv := core.NewKindInvestigation("namespace", b.ContextName(), b.Namespace(), ref)
	for _, kind := range []string{"pods", "deployments", "services"} {
		inv.AddObservation(core.Observation{Title: kind, Source: "kubernetes/" + kind, State: "unavailable", Errors: []string{"403 forbidden"}})
	}
	inv.AddObservation(core.Observation{Title: "Namespace Warning events", Source: "kubernetes/events", State: "sampled", Format: "json", Payload: b.payload})
	out := core.EvaluateInvestigationOutcome(inv)
	inv.Outcome = &out
	return inv
}

func TestCollectNamespaceRetainedEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		exit          int
	}{
		{"omitted", `{"omitted":true,"reason":"Structured evidence exceeded the capture limit"}`, 1},
		{"empty", `{"events":[],"matched_count":0,"truncated":false}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "case.json")
			if err := os.WriteFile(path, []byte("known good"), 0600); err != nil {
				t.Fatal(err)
			}
			opts := Options{Format: "json", Quiet: true, OutPath: path, InvestigationTimeout: 5 * time.Second}
			var stdout, stderr bytes.Buffer
			code := runCollect(context.Background(), opts, namespaceEventsBackend{demo.New(), tc.payload}, &stdout, &stderr)
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if code != tc.exit || stdout.Len() != 0 || (tc.exit == 1 && string(got) != "known good") {
				t.Fatalf("exit=%d stdout=%d preserved=%t stderr=%q", code, stdout.Len(), string(got) == "known good", stderr.String())
			}
			if tc.exit == 0 {
				var b bundle.Bundle
				if err := json.Unmarshal(got, &b); err != nil {
					t.Fatal(err)
				}
				if b.Investigation == nil || b.Investigation.Outcome == nil || b.Investigation.Outcome.Status != core.StatusPartial {
					t.Fatal("expected a partial bundle at the destination")
				}
			}
		})
	}
}

func TestR11TypedOutcomesForAskAndCollect(t *testing.T) {
	t.Run("mock HTTP 500 on general ask exits 1 without corrupting JSON stdout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "internal error", http.StatusInternalServerError)
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		opts := Options{
			Command:              "ask",
			Demo:                 true,
			Format:               "json",
			Quiet:                true,
			Args:                 []string{"list all pods in demo"},
			InvestigationTimeout: 10 * time.Second,
		}
		settings := config.DefaultModelSettings()
		settings.BaseURL = srv.URL
		settings.Model = "test-model"
		code := runAsk(context.Background(), opts, demo.New(), settings, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 on HTTP 500 general ask, got %d (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
		}
		var env map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
			t.Fatalf("stdout must remain valid JSON on error: %v\nstdout=%s", err, stdout.String())
		}
	})

	t.Run("timed-out child with live parent exits 1", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		opts := Options{
			Command:              "ask",
			Demo:                 true,
			Format:               "json",
			Quiet:                true,
			Args:                 []string{"what pods exist?"},
			InvestigationTimeout: 80 * time.Millisecond,
		}
		settings := config.DefaultModelSettings()
		settings.BaseURL = srv.URL
		settings.Model = "test-model"
		settings.Timeout = 2 * time.Second
		settings.InvestigationTimeout = 80 * time.Millisecond
		// Parent ctx is live (Background), child InvestigationTimeout expires!
		code := runAsk(context.Background(), opts, demo.New(), settings, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("timed-out child with live parent exited %d, want 1", code)
		}
	})

	t.Run("cancellation exits 1", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var stdout, stderr bytes.Buffer
		opts := Options{Command: "ask", Demo: true, Format: "json", Quiet: true, Args: []string{"why is checkout restarting?"}, InvestigationTimeout: 5 * time.Second}
		code := runAsk(ctx, opts, demo.New(), config.DefaultModelSettings(), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("cancelled ask exited %d, want 1", code)
		}
	})

	t.Run("successful deterministic fallback on HTTP 500 model during crashloop exits 0", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "model down", http.StatusInternalServerError)
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		opts := Options{
			Command:              "ask",
			Demo:                 true,
			Format:               "json",
			Quiet:                true,
			Args:                 []string{"why is checkout restarting?"},
			InvestigationTimeout: 10 * time.Second,
		}
		settings := config.DefaultModelSettings()
		settings.BaseURL = srv.URL
		settings.Model = "test-model"
		code := runAsk(context.Background(), opts, demo.New(), settings, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0 for grounded deterministic fallback, got %d (stderr=%s)", code, stderr.String())
		}
	})

	t.Run("missing demo deployment exits 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Run([]string{"collect", "--demo", "deploy/does-not-exist", "-q"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("missing demo deployment exited %d, want 1", code)
		}
	})

	t.Run("successful empty list and partial RBAC access exit 0 with explicit gaps", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		emptyOpts := Options{Command: "collect", Format: "json", Quiet: true, InvestigationTimeout: 5 * time.Second}
		code := runCollect(context.Background(), emptyOpts, kube.NewWithClient(fake.NewClientset(), "test", "empty-ns"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("successful empty list collect exited %d, want 0 (stderr=%s)", code, stderr.String())
		}
		var emptyJSON map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &emptyJSON); err != nil {
			t.Fatalf("empty list stdout invalid JSON: %v", err)
		}

		// Partial RBAC: Pod GET succeeds while Events LIST returns 403.
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "billing-1", Namespace: "apps", UID: "pod-1"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:1"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: false, RestartCount: 2}}},
		}
		api := fake.NewClientset(pod)
		api.PrependReactor("list", "events", func(action ktesting.Action) (bool, kruntime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "events"}, "", os.ErrPermission)
		})
		stdout.Reset()
		stderr.Reset()
		partOpts := Options{Command: "collect", Format: "json", Quiet: true, Args: []string{"pod/billing-1"}, InvestigationTimeout: 5 * time.Second}
		code = runCollect(context.Background(), partOpts, kube.NewWithClient(api, "test", "apps"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("partial RBAC collect exited %d, want 0 (stderr=%s)", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), `"status": "partial"`) || !strings.Contains(stdout.String(), "403") {
			t.Fatalf("partial RBAC JSON missing explicit partial outcome/gaps:\n%s", stdout.String())
		}
	})

	t.Run("compiled CLI process exit codes and stream separation", func(t *testing.T) {
		binName := "kubix-test"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		binPath := filepath.Join(t.TempDir(), binName)
		buildCmd := exec.Command("go", "build", "-o", binPath, "../../cmd/kubix")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build kubix binary: %v\n%s", err, string(out))
		}
		runBin := func(args ...string) (int, string, string) {
			cmd := exec.Command(binPath, args...)
			var outBuf, errBuf bytes.Buffer
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf
			err := cmd.Run()
			code := 0
			if err != nil {
				var ee *exec.ExitError
				if ok := func() bool {
					if e, ok := err.(*exec.ExitError); ok {
						ee = e
						return true
					}
					return false
				}(); ok {
					code = ee.ExitCode()
				} else {
					t.Fatalf("run binary %v: %v", args, err)
				}
			}
			return code, outBuf.String(), errBuf.String()
		}

		// Exit 0 on demo collect JSON: stdout must be pure valid JSON (progress goes to stderr).
		code, outStr, errStr := runBin("collect", "--demo", "--format", "json", "pod/checkout-7d9b6-x2k9p")
		if code != 0 {
			t.Fatalf("demo pod collect process exit=%d stderr=%q", code, errStr)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(outStr), &parsed); err != nil {
			t.Fatalf("collect JSON stdout polluted: %v\nstdout=%s\nstderr=%s", err, outStr, errStr)
		}

		// Exit 1 on missing demo Deployment: JSON stdout stays valid JSON and stderr carries diagnostic.
		code, outStr, errStr = runBin("collect", "--demo", "--format", "json", "deploy/does-not-exist", "-q")
		if code != 1 {
			t.Fatalf("missing demo deploy process exit=%d want 1", code)
		}
		if err := json.Unmarshal([]byte(outStr), &parsed); err != nil {
			t.Fatalf("failed collect JSON stdout invalid: %v\nstdout=%s", err, outStr)
		}

		// Exit 2 on usage error: 0 bytes on stdout, error on stderr.
		code, outStr, errStr = runBin("collect", "--demo", "secret/foo")
		if code != 2 || outStr != "" || errStr == "" {
			t.Fatalf("usage error exit=%d stdout=%q stderr=%q", code, outStr, errStr)
		}
	})
}
