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

	"github.com/evan-ctrlai/kubix/internal/config"
	"github.com/evan-ctrlai/kubix/internal/demo"
	"github.com/evan-ctrlai/kubix/internal/kube"
)

func TestR12AskQuestionSanitizedConsistently(t *testing.T) {
	const rawSecret = "AKIAIOSFODNN7EXAMPLE"
	const rawPass = "super-secret-pass-987"
	var capturedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		capturedBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"Checked [R1]."}}]}`)
	}))
	defer srv.Close()

	oversized := "benign-prefix \x1b[31m\x00 password=" + rawPass + " key=" + rawSecret + " " + strings.Repeat("日", 33000)

	outPath := filepath.Join(t.TempDir(), "ask.json")
	var stdout, stderr bytes.Buffer
	opts := Options{
		Command:              "ask",
		Demo:                 true,
		Format:               "json",
		Quiet:                true,
		OutPath:              outPath,
		Args:                 []string{oversized},
		InvestigationTimeout: 10 * time.Second,
	}
	settings := config.DefaultModelSettings()
	settings.BaseURL = srv.URL
	settings.Model = "test-model"
	settings.Timeout = 5 * time.Second
	settings.InvestigationTimeout = 10 * time.Second

	_ = runAsk(context.Background(), opts, demo.New(), settings, &stdout, &stderr)

	// Check captured model request has no raw secret or control chars.
	if strings.Contains(capturedBody, rawSecret) || strings.Contains(capturedBody, rawPass) || strings.Contains(capturedBody, "\x1b") || strings.Contains(capturedBody, `\u001b`) {
		t.Fatalf("raw secret or control char leaked to model request")
	}

	// Check JSON on disk (or stdout mode) never contains raw markers or controls.
	diskBytes, err := os.ReadFile(outPath)
	if err == nil {
		if strings.Contains(string(diskBytes), rawSecret) || strings.Contains(string(diskBytes), rawPass) || strings.Contains(string(diskBytes), `\u001b`) || strings.Contains(string(diskBytes), `\u0000`) {
			t.Fatalf("raw secret or control char leaked into ask JSON file: %q", string(diskBytes[:min(len(diskBytes), 300)]))
		}
	}

	// Also verify stdout JSON mode directly.
	stdout.Reset()
	stderr.Reset()
	opts.OutPath = ""
	_ = runAsk(context.Background(), opts, demo.New(), settings, &stdout, &stderr)
	outStr := stdout.String()
	if strings.Contains(outStr, rawSecret) || strings.Contains(outStr, rawPass) || strings.Contains(outStr, `\u001b`) || strings.Contains(outStr, `\u0000`) {
		t.Fatalf("raw secret or control char leaked into ask JSON stdout: %q", outStr[:min(len(outStr), 300)])
	}
	var env map[string]any
	if err := json.Unmarshal([]byte(outStr), &env); err != nil {
		t.Fatalf("stdout is not valid JSON: %v", err)
	}
	q, _ := env["question"].(string)
	if !strings.Contains(q, "benign-prefix") {
		t.Fatalf("benign prefix lost in sanitized question: %q", q[:min(len(q), 120)])
	}
	if utf8.RuneCountInString(q) > 32000 {
		t.Fatalf("sanitized question exceeded 32000 runes: %d", utf8.RuneCountInString(q))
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
