package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/evan-ctrlai/kubix/internal/agent"
	"github.com/evan-ctrlai/kubix/internal/config"
	"github.com/evan-ctrlai/kubix/internal/kube"
	"github.com/evan-ctrlai/kubix/internal/tui"
)

func TestSessionOpenerIsolatedScopeAndCancellation(t *testing.T) {
	fixture := `apiVersion: v1
kind: Config
current-context: first
clusters:
- name: fake
  cluster:
    server: https://127.0.0.1:1
contexts:
- name: first
  context:
    cluster: fake
    namespace: first-ns
- name: second
  context:
    cluster: fake
    namespace: second-ns
`
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	opener := sessionOpener(Options{Kubeconfig: path, AllNamespaces: true}, config.DefaultModelSettings(), false)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	var opened []tui.Session
	for _, tc := range []struct {
		scope tui.SessionScope
		want  string
	}{
		{tui.SessionScope{Context: "first", Mode: tui.ScopeContextDefault}, "first-ns"},
		{tui.SessionScope{Context: "second", Mode: tui.ScopeContextDefault}, "second-ns"},
		{tui.SessionScope{Context: "second", Mode: tui.ScopeContextDefault, Namespace: "preview"}, "preview"},
		{tui.SessionScope{Context: "first", Mode: tui.ScopeExplicitNamespace, Namespace: "payments"}, "payments"},
		{tui.SessionScope{Context: "first", Mode: tui.ScopeAllNamespaces}, ""},
		{tui.SessionScope{Context: "second", Mode: tui.ScopeAllNamespaces}, ""},
	} {
		session, err := opener(context.Background(), tc.scope)
		if err != nil {
			t.Fatalf("open %+v: %v", tc.scope, err)
		}
		if c, ok := session.Investigator.(interface{ Close() }); ok {
			t.Cleanup(c.Close)
		}
		if session.Backend.ContextName() != tc.scope.Context || session.Backend.Namespace() != tc.want {
			t.Fatalf("requested %+v, got %s/%q", tc.scope, session.Backend.ContextName(), session.Backend.Namespace())
		}
		for _, other := range opened {
			if session.Backend == other.Backend || session.Investigator == other.Investigator {
				t.Fatal("sessions share mutable investigator or backend")
			}
		}
		opened = append(opened, session)
		if bad, err := opener(cancelled, tc.scope); !errors.Is(err, context.Canceled) || bad.Backend != nil || bad.Investigator != nil {
			t.Fatalf("cancelled opener=%+v %v", bad, err)
		}
	}
	for _, invalid := range []tui.SessionScope{
		{Context: "missing", Mode: tui.ScopeContextDefault},
		{Context: "first", Mode: tui.ScopeContextDefault, Namespace: "INVALID_NS"},
		{Context: "first", Mode: tui.ScopeExplicitNamespace, Namespace: "INVALID_NS"},
		{Context: "first", Mode: tui.ScopeExplicitNamespace},
	} {
		if _, err := opener(context.Background(), invalid); err == nil {
			t.Fatalf("invalid scope succeeded: %+v", invalid)
		}
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != fixture {
		t.Fatal("session opener modified kubeconfig")
	}
}

// The clipboard library chooses its reader at process startup. Give the test
// binary only a synthetic reader on PATH before it initializes Bubbles.
func TestNamespaceClipboardScope(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("clipboard reader cannot be isolated via PATH on this platform")
	}
	if dir := os.Getenv("KUBIX_TEST_CLIPBOARD"); dir != "" && os.Getenv("PATH") == dir {
		testSessionScope(t, true)
		return
	}
	dir := t.TempDir()
	for _, name := range []string{"xclip", "pbpaste"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nprintf %s \"$KUBIX_TEST_PASTE\"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), "PATH="+dir, "KUBIX_TEST_CLIPBOARD="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clipboard test: %v\n%s", err, out)
	}
}

func TestR06EndToEndCLIAndTUIScopeMatchesPickerAndFirstListWithoutKubeconfigWrites(t *testing.T) {
	testSessionScope(t, false)
}

func testSessionScope(t *testing.T, clipboard bool) {
	var mu sync.Mutex
	var podListPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			t.Errorf("unexpected %s request", r.Method)
		}
		if strings.HasSuffix(r.URL.Path, "/pods") {
			if r.URL.Query().Get("limit") != "50" || r.URL.Query().Get("continue") != "" {
				t.Errorf("expected bounded first page, got %s", r.URL)
			}
			mu.Lock()
			podListPaths = append(podListPaths, r.URL.Path)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(&corev1.PodList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"}})
			return
		}
		if r.URL.Path == "/alpha/api/v1/namespaces" {
			_ = json.NewEncoder(w).Encode(&corev1.NamespaceList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NamespaceList"},
				Items: []corev1.Namespace{
					{ObjectMeta: metav1.ObjectMeta{Name: "all"}},
					{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
					{ObjectMeta: metav1.ObjectMeta{Name: "dev-payments"}},
					{ObjectMeta: metav1.ObjectMeta{Name: "payments"}},
					{ObjectMeta: metav1.ObjectMeta{Name: "billing"}},
				},
			})
			return
		}
		t.Errorf("unexpected request to %s", r.URL)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	fixture := `apiVersion: v1
kind: Config
current-context: alpha
clusters:
- name: alpha
  cluster:
    server: ` + srv.URL + `/alpha
- name: beta
  cluster:
    server: ` + srv.URL + `/beta
contexts:
- name: alpha
  context:
    cluster: alpha
    namespace: alpha-default
- name: beta
  context:
    cluster: beta
    namespace: beta-default
`
	path := filepath.Join(t.TempDir(), "config")
	settings := config.DefaultModelSettings()
	for _, tc := range []struct {
		name                             string
		opts                             Options
		betaPreview, betaPath, alphaPath string
	}{
		{"context default", Options{}, "beta-default", "/beta/api/v1/namespaces/beta-default/pods", "/alpha/api/v1/namespaces/alpha-default/pods"},
		{"explicit", Options{Namespace: "billing", NamespaceExplicit: true}, "billing", "/beta/api/v1/namespaces/billing/pods", "/alpha/api/v1/namespaces/billing/pods"},
		{"all then narrow", Options{AllNamespaces: true}, "all namespaces", "/beta/api/v1/pods", "/alpha/api/v1/namespaces/payments/pods"},
	} {
		if clipboard && tc.name != "context default" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			opts.Kubeconfig, opts.Context = path, "alpha"
			if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
				t.Fatal(err)
			}
			initial, err := kube.NewScoped(opts.Context, path, kube.ScopeOptions{Namespace: opts.Namespace, NamespaceExplicit: opts.NamespaceExplicit, AllNamespaces: opts.AllNamespaces})
			if err != nil {
				t.Fatal(err)
			}
			workspace := tui.New(context.Background(), initial, agent.New(initial, settings, false), false)
			defer workspace.Close()
			// The current choice must also match the backend if discovery sees a newer file.
			atDiscovery := strings.Replace(fixture, "alpha-default", "new-alpha-default", 1)
			if err := os.WriteFile(path, []byte(atDiscovery), 0600); err != nil {
				t.Fatal(err)
			}
			configureSessions(workspace, initial, opts, settings)
			key := func(k tea.KeyType) tea.Cmd {
				_, cmd := workspace.Update(tea.KeyMsg{Type: k})
				return cmd
			}
			checkConfig := func(want string) {
				t.Helper()
				if data, err := os.ReadFile(path); err != nil || string(data) != want {
					t.Fatalf("switch changed kubeconfig: %v", err)
				}
			}
			checkList := func(cmd tea.Cmd, want string) {
				t.Helper()
				for cmd != nil {
					_, cmd = workspace.Update(cmd())
				}
				mu.Lock()
				defer mu.Unlock()
				if len(podListPaths) != 1 || podListPaths[0] != want {
					t.Errorf("got LISTs %v, want exactly [%s]", podListPaths, want)
				}
				podListPaths = nil
			}
			checkSelection := func(name string) {
				t.Helper()
				want, header := "/alpha/api/v1/namespaces/"+name+"/pods", name
				if name == "*" {
					want, header = "/alpha/api/v1/pods", "all namespaces"
				}
				for _, reopen := range []bool{false, true} {
					if reopen {
						key(tea.KeyCtrlK)
					}
					checkList(key(tea.KeyEnter), want)
					if !strings.Contains(ansi.Strip(workspace.View()), "alpha  /  "+header+"  ") {
						t.Errorf("active header diverged from %q (reopen=%t)", header, reopen)
					}
				}
			}
			if clipboard {
				for _, name := range []string{"all", "payments"} {
					for _, cmd := range key(tea.KeyCtrlN)().(tea.BatchMsg) {
						workspace.Update(cmd())
					}
					key(tea.KeyDown)
					workspace.Update(textinput.Blink())
					if !strings.Contains(ansi.Strip(workspace.View()), "> all") {
						t.Fatal("blink moved the selection off the literal namespace all")
					}
					t.Setenv("KUBIX_TEST_PASTE", name)
					paste := key(tea.KeyCtrlV)
					if paste == nil {
						t.Fatal("Ctrl+V returned no clipboard command")
					}
					workspace.Update(paste())
					view := ansi.Strip(workspace.View())
					if !strings.Contains(view, "› "+name) {
						t.Fatalf("clipboard did not populate the input with %q", name)
					}
					if !strings.Contains(view, "> "+name) {
						t.Errorf("pasted %q but the exact namespace was not highlighted", name)
					}
					checkSelection(name)
				}
				checkConfig(atDiscovery)
				return
			}
			if opts.AllNamespaces {
				for _, late := range []bool{false, true} {
					for _, pick := range []struct {
						typed, want string
						down        bool
					}{
						{"all", "all", false},
						{"all", "*", true},
						{"*", "*", false},
						{"payments", "dev-payments", true},
						{"payments", "payments", false},
					} {
						discovery := key(tea.KeyCtrlN)().(tea.BatchMsg)
						typeName := func() { workspace.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(pick.typed)}) }
						if late {
							typeName()
						}
						for _, cmd := range discovery {
							workspace.Update(cmd())
						}
						if !late {
							typeName()
						}
						if pick.down {
							key(tea.KeyDown)
						}
						if !strings.Contains(ansi.Strip(workspace.View()), "> "+pick.want) {
							t.Errorf("typed %q, down=%t, late=%t: expected highlight on %q", pick.typed, pick.down, late, pick.want)
						}
						checkSelection(pick.want)
					}
				}
			}
			key(tea.KeyCtrlK)
			checkList(key(tea.KeyEnter), tc.alphaPath)
			key(tea.KeyCtrlK)
			key(tea.KeyDown)
			if !strings.Contains(ansi.Strip(workspace.View()), "namespace: "+tc.betaPreview) {
				t.Fatalf("missing preview %q", tc.betaPreview)
			}
			checkConfig(atDiscovery)
			// Simulate an external edit between displaying the picker and pressing Enter.
			changed := strings.Replace(atDiscovery, "beta-default", "drifted-ns", 1)
			if err := os.WriteFile(path, []byte(changed), 0600); err != nil {
				t.Fatal(err)
			}
			checkList(key(tea.KeyEnter), tc.betaPath)
			if !strings.Contains(ansi.Strip(workspace.View()), "beta  /  "+tc.betaPreview) {
				t.Errorf("active header diverged from %q", tc.betaPreview)
			}
			key(tea.KeyCtrlK)
			key(tea.KeyUp)
			checkList(key(tea.KeyEnter), tc.alphaPath)
			checkConfig(changed)

			// A completed open can arrive after cancellation. Only the old scope may refresh.
			key(tea.KeyCtrlK)
			key(tea.KeyDown)
			late := key(tea.KeyEnter)()
			checkList(key(tea.KeyEsc), tc.alphaPath)
			checkConfig(changed)

			// Remove the selected context. Opening must fail without falling back to current-context.
			key(tea.KeyCtrlK)
			key(tea.KeyDown)
			removed := strings.Replace(changed, "- name: beta\n  context:", "- name: gone\n  context:", 1)
			if err := os.WriteFile(path, []byte(removed), 0600); err != nil {
				t.Fatal(err)
			}
			retry := key(tea.KeyEnter)
			if _, cmd := workspace.Update(late); cmd != nil {
				t.Fatal("cancelled result displaced a newer switch to the same scope")
			}
			checkList(retry, tc.alphaPath)
			checkConfig(removed)
		})
	}
}

func TestR06KubeconfigContextLiterallyNamedInClusterIsNotHijacked(t *testing.T) {
	fixture := `apiVersion: v1
kind: Config
current-context: prod
clusters:
- name: prod-cluster
  cluster:
    server: https://127.0.0.1:1
- name: incluster-named
  cluster:
    server: https://127.0.0.1:2
contexts:
- name: prod
  context:
    cluster: prod-cluster
    namespace: prod-ns
- name: in-cluster
  context:
    cluster: incluster-named
    namespace: ic-ns
`
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	// Simulate default KUBECONFIG env with opts.Kubeconfig == "" and opts.Context == "".
	t.Setenv("KUBECONFIG", path)
	opener := sessionOpener(Options{}, config.DefaultModelSettings(), false)
	sess, err := opener(context.Background(), tui.SessionScope{Context: "in-cluster", Mode: tui.ScopeContextDefault})
	if err != nil {
		t.Fatalf("opening kubeconfig context literally named in-cluster failed: %v", err)
	}
	defer func() {
		if c, ok := sess.Investigator.(interface{ Close() }); ok {
			c.Close()
		}
	}()
	if sess.Backend.ContextName() != "in-cluster" || sess.Backend.Namespace() != "ic-ns" {
		t.Fatalf("context literally named in-cluster was hijacked: got ctx=%q ns=%q, want ctx=in-cluster ns=ic-ns",
			sess.Backend.ContextName(), sess.Backend.Namespace())
	}
}
