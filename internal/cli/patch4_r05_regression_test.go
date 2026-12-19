package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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

func assertNoStagingFiles(t *testing.T, dir string, expectedNames ...string) {
	t.Helper()
	want := map[string]bool{}
	for _, n := range expectedNames {
		want[n] = true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		if !want[e.Name()] {
			t.Fatalf("leftover staging or unexpected file in %s: %s", dir, e.Name())
		}
	}
}

func TestR05SafeFilePublicationForCollectAndAsk(t *testing.T) {
	const sentinel = "LAST-GOOD-EVIDENCE-SENTINEL\n"

	t.Run("failed collect and failed ask preserve existing file bytes and mode", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "bundle.json")
		if err := os.WriteFile(dest, []byte(sentinel), 0644); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(dest, 0644); err != nil {
				t.Fatal(err)
			}
		}
		origInfo, err := os.Stat(dest)
		if err != nil {
			t.Fatal(err)
		}

		// 1) Failed collect (missing demo deployment)
		var stdout, stderr bytes.Buffer
		code := Run([]string{"collect", "--demo", "deploy/does-not-exist", "--format", "json", "--out", dest, "-q"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("failed collect exited %d, want 1", code)
		}
		got, err := os.ReadFile(dest)
		if err != nil || string(got) != sentinel {
			t.Fatalf("failed collect clobbered destination: err=%v got=%q", err, string(got))
		}
		info, _ := os.Stat(dest)
		if runtime.GOOS != "windows" && info.Mode().Perm() != origInfo.Mode().Perm() {
			t.Fatalf("failed collect altered mode: got %o want %o", info.Mode().Perm(), origInfo.Mode().Perm())
		}
		assertNoStagingFiles(t, dir, "bundle.json")

		// 2) Failed ask (mock HTTP 500)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer srv.Close()
		settings := config.DefaultModelSettings()
		settings.BaseURL = srv.URL
		settings.Model = "test"
		stdout.Reset()
		stderr.Reset()
		askOpts := Options{Command: "ask", Demo: true, Format: "json", Quiet: true, OutPath: dest, Args: []string{"list pods"}, InvestigationTimeout: 5 * time.Second}
		code = runAsk(context.Background(), askOpts, demo.New(), settings, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("failed ask exited %d, want 1", code)
		}
		got, err = os.ReadFile(dest)
		if err != nil || string(got) != sentinel {
			t.Fatalf("failed ask clobbered destination: err=%v got=%q", err, string(got))
		}
		info, _ = os.Stat(dest)
		if runtime.GOOS != "windows" && info.Mode().Perm() != origInfo.Mode().Perm() {
			t.Fatalf("failed ask altered mode: got %o want %o", info.Mode().Perm(), origInfo.Mode().Perm())
		}
		assertNoStagingFiles(t, dir, "bundle.json")

		// 3) Successful replacement produces valid JSON and 0600 private permissions on POSIX (no 0644 inherited!).
		stdout.Reset()
		stderr.Reset()
		code = Run([]string{"collect", "--demo", "pod/checkout-7d9b6-x2k9p", "--format", "json", "--out", dest, "-q"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("successful collect exited %d: %s", code, stderr.String())
		}
		got, err = os.ReadFile(dest)
		if err != nil {
			t.Fatal(err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(got, &parsed); err != nil {
			t.Fatalf("replaced file invalid JSON: %v", err)
		}
		info, _ = os.Stat(dest)
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatalf("replaced file did not enforce 0600 on POSIX: got %o", info.Mode().Perm())
		}
		assertNoStagingFiles(t, dir, "bundle.json")
	})

	t.Run("fresh path, partial RBAC capture with visible gaps, and independent stdout mode", func(t *testing.T) {
		dir := t.TempDir()
		fresh := filepath.Join(dir, "partial.json")

		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "billing-1", Namespace: "apps", UID: "pod-1"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:1"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: false, RestartCount: 3}}},
		}
		api := fake.NewClientset(pod)
		api.PrependReactor("list", "events", func(action ktesting.Action) (bool, kruntime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "events"}, "", errors.New("denied"))
		})

		var stdout, stderr bytes.Buffer
		opts := Options{Command: "collect", Format: "json", Quiet: true, OutPath: fresh, Args: []string{"pod/billing-1"}, InvestigationTimeout: 5 * time.Second}
		code := runCollect(context.Background(), opts, kube.NewWithClient(api, "test", "apps"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("partial RBAC collect exited %d, want 0 (stderr=%s)", code, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout when --out is set, got %q", stdout.String())
		}
		got, err := os.ReadFile(fresh)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(got), `"status": "partial"`) || !strings.Contains(string(got), "403") {
			t.Fatalf("published partial capture missing visible gaps:\n%s", string(got))
		}
		info, _ := os.Stat(fresh)
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatalf("fresh file mode on POSIX = %o, want 0600", info.Mode().Perm())
		}
		assertNoStagingFiles(t, dir, "partial.json")

		// Stdout mode remains independent.
		stdout.Reset()
		stderr.Reset()
		opts.OutPath = ""
		code = runCollect(context.Background(), opts, kube.NewWithClient(api, "test", "apps"), &stdout, &stderr)
		if code != 0 || !strings.Contains(stdout.String(), "billing-1") {
			t.Fatalf("stdout mode broken: code=%d len=%d", code, stdout.Len())
		}
	})

	t.Run("cancellation before publish preserves existing destination", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "cancel.json")
		if err := os.WriteFile(dest, []byte(sentinel), 0644); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var stdout bytes.Buffer
		if err := writeCLIOutputCtx(ctx, dest, []byte(`{"new":true}`), &stdout); err == nil {
			t.Fatal("expected error publishing with cancelled context")
		}
		got, _ := os.ReadFile(dest)
		if string(got) != sentinel {
			t.Fatalf("cancelled publish clobbered destination: %q", string(got))
		}
		assertNoStagingFiles(t, dir, "cancel.json")
	})

	t.Run("mid-publish cancellation, write failure, close failure, and rename failure preserve destination and leave no staging files", func(t *testing.T) {
		type faultFile struct {
			*os.File
			failWrite bool
			failClose bool
		}
		// Ensure wrapper satisfies stagedFile with injectable write/close errors.
		wrap := func(f *os.File, failWrite, failClose bool) stagedFile {
			return &faultWrapper{File: f, failWrite: failWrite, failClose: failClose}
		}
		_ = faultFile{}

		cases := []struct {
			name      string
			failWrite bool
			failClose bool
			failMove  bool
			cancelMid bool
		}{
			{"injected write failure", true, false, false, false},
			{"injected close failure", false, true, false, false},
			{"injected replacement failure", false, false, true, false},
			{"cancelled after close before rename", false, false, false, true},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				dest := filepath.Join(dir, "last-good.json")
				if err := os.WriteFile(dest, []byte(sentinel), 0644); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				removedDest := false
				pub := filePublisher{
					createTemp: func(d, pattern string) (stagedFile, error) {
						f, err := os.CreateTemp(d, pattern)
						if err != nil {
							return nil, err
						}
						return wrap(f, tc.failWrite, tc.failClose), nil
					},
					rename: func(oldpath, newpath string) error {
						if tc.failMove {
							return errors.New("injected rename failure")
						}
						return os.Rename(oldpath, newpath)
					},
					remove: func(name string) error {
						if filepath.Clean(name) == filepath.Clean(dest) {
							removedDest = true
						}
						return os.Remove(name)
					},
					beforePub: func() {
						if tc.cancelMid {
							cancel()
						}
					},
				}

				if err := pub.publish(ctx, dest, []byte(`{"replacement":true}`)); err == nil {
					t.Fatalf("%s expected publish error, got nil", tc.name)
				}
				if removedDest {
					t.Fatalf("%s illegally deleted previous destination", tc.name)
				}
				got, err := os.ReadFile(dest)
				if err != nil || string(got) != sentinel {
					t.Fatalf("%s corrupted previous destination: err=%v got=%q", tc.name, err, string(got))
				}
				assertNoStagingFiles(t, dir, "last-good.json")
			})
		}
	})

	t.Run("platform permission and replacement semantics", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "priv.json")
		if err := os.WriteFile(dest, []byte(sentinel), 0644); err != nil {
			t.Fatal(err)
		}
		if err := writeCLIOutputCtx(context.Background(), dest, []byte(`{"ok":true}`+"\n"), &bytes.Buffer{}); err != nil {
			t.Fatalf("publish failed: %v", err)
		}
		info, err := os.Stat(dest)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			// On Windows, os.Rename replaces existing regular files via MoveFileExW
			// without deleting first; permissions inherit from directory NTFS ACLs.
			if info.IsDir() || !info.Mode().IsRegular() {
				t.Fatalf("unexpected Windows file mode: %v", info.Mode())
			}
		} else if info.Mode().Perm() != 0600 {
			t.Fatalf("expected 0600 on POSIX, got %o", info.Mode().Perm())
		}
		assertNoStagingFiles(t, dir, "priv.json")
	})
}

type faultWrapper struct {
	*os.File
	failWrite bool
	failClose bool
}

func (w *faultWrapper) Write(p []byte) (int, error) {
	if w.failWrite {
		return 0, errors.New("injected write error")
	}
	return w.File.Write(p)
}

func (w *faultWrapper) Close() error {
	err := w.File.Close()
	if w.failClose {
		return errors.New("injected close error")
	}
	return err
}
