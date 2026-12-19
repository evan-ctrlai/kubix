package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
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
	first, err := opener(context.Background(), tui.SessionScope{Context: "first", Mode: tui.ScopeContextDefault})
	if err != nil {
		t.Fatal(err)
	}
	second, err := opener(context.Background(), tui.SessionScope{Context: "second", Mode: tui.ScopeContextDefault})
	if err != nil {
		t.Fatal(err)
	}
	if first.Backend.Namespace() != "first-ns" || second.Backend.Namespace() != "second-ns" {
		t.Fatalf("lost context default namespace: first=%q second=%q", first.Backend.Namespace(), second.Backend.Namespace())
	}
	// Explicit namespace scope overrides startup --all-namespaces flag cleanly.
	explicit, err := opener(context.Background(), tui.SessionScope{Context: "first", Mode: tui.ScopeExplicitNamespace, Namespace: "payments"})
	if err != nil {
		t.Fatalf("explicit scope failed: %v", err)
	}
	if explicit.Backend.Namespace() != "payments" {
		t.Fatalf("explicit scope lost payments: got %q", explicit.Backend.Namespace())
	}
	// All-namespaces scope opens empty namespace explicitly.
	allNS, err := opener(context.Background(), tui.SessionScope{Context: "second", Mode: tui.ScopeAllNamespaces})
	if err != nil {
		t.Fatalf("all-namespaces scope failed: %v", err)
	}
	if allNS.Backend.Namespace() != "" {
		t.Fatalf("all-namespaces scope expected empty namespace, got %q", allNS.Backend.Namespace())
	}
	if first.Backend == second.Backend || first.Investigator == second.Investigator {
		t.Fatal("sessions share mutable investigator or backend")
	}
	for _, i := range []interface{}{first.Investigator, second.Investigator, explicit.Investigator, allNS.Investigator} {
		if c, ok := i.(interface{ Close() }); ok {
			c.Close()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	bad, err := opener(ctx, tui.SessionScope{Context: "second", Mode: tui.ScopeContextDefault})
	if !errors.Is(err, context.Canceled) || bad.Backend != nil || bad.Investigator != nil {
		t.Fatalf("cancelled opener=%+v %v", bad, err)
	}
	if _, err := opener(context.Background(), tui.SessionScope{Context: "missing", Mode: tui.ScopeContextDefault}); err == nil {
		t.Fatal("unknown context succeeded")
	}
	after, _ := os.ReadFile(path)
	if string(after) != fixture {
		t.Fatal("factory wrote config")
	}
}

func TestNamespaceSessionOpenerIsolatedScopeAndCancellation(t *testing.T) {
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
`
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	opener := namespaceSessionOpener(Options{Kubeconfig: path}, config.DefaultModelSettings(), false)
	scoped, err := opener(context.Background(), "first", "payments", false)
	if err != nil {
		t.Fatalf("explicit namespace failed: %v", err)
	}
	if scoped.Backend.Namespace() != "payments" || scoped.Backend.ContextName() != "first" {
		t.Fatalf("unexpected scoped backend: ctx=%q ns=%q", scoped.Backend.ContextName(), scoped.Backend.Namespace())
	}
	all, err := opener(context.Background(), "first", "", true)
	if err != nil {
		t.Fatalf("all-namespaces failed: %v", err)
	}
	if all.Backend.Namespace() != "" || all.Backend.ContextName() != "first" {
		t.Fatalf("unexpected all-namespaces backend: ctx=%q ns=%q", all.Backend.ContextName(), all.Backend.Namespace())
	}
	if scoped.Backend == all.Backend || scoped.Investigator == all.Investigator {
		t.Fatal("namespace sessions share mutable state")
	}
	for _, i := range []any{scoped.Investigator, all.Investigator} {
		if c, ok := i.(interface{ Close() }); ok {
			c.Close()
		}
	}
	if _, err := opener(context.Background(), "first", "INVALID_NS", false); err == nil {
		t.Fatal("invalid namespace succeeded")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if bad, err := opener(ctx, "first", "payments", false); !errors.Is(err, context.Canceled) || bad.Backend != nil || bad.Investigator != nil {
		t.Fatalf("cancelled namespace opener=%+v %v", bad, err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != fixture {
		t.Fatal("namespace opener modified kubeconfig")
	}
}

func TestR06EndToEndCLIAndTUIScopeMatchesPickerAndFirstListWithoutKubeconfigWrites(t *testing.T) {
	var mu sync.Mutex
	var podListPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/pods") {
			mu.Lock()
			podListPaths = append(podListPaths, r.URL.Path)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(&corev1.PodList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"}})
			return
		}
		if r.URL.Path == "/api/v1/namespaces" {
			_ = json.NewEncoder(w).Encode(&corev1.NamespaceList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "NamespaceList"},
				Items: []corev1.Namespace{
					{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
					{ObjectMeta: metav1.ObjectMeta{Name: "payments"}},
					{ObjectMeta: metav1.ObjectMeta{Name: "billing"}},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	fixture := `apiVersion: v1
kind: Config
current-context: alpha
clusters:
- name: fake
  cluster:
    server: ` + srv.URL + `
contexts:
- name: alpha
  context:
    cluster: fake
    namespace: alpha-default
- name: beta
  context:
    cluster: fake
    namespace: beta-default
`
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}

	opts := Options{Kubeconfig: path, Context: "alpha", AllNamespaces: true}
	settings := config.DefaultModelSettings()
	initialBackend, err := kube.NewScoped(opts.Context, opts.Kubeconfig, kube.ScopeOptions{AllNamespaces: true})
	if err != nil {
		t.Fatal(err)
	}
	workspace := tui.New(context.Background(), initialBackend, agent.New(initialBackend, settings, false), false)
	defer workspace.Close()
	workspace.ConfigureNamespaces(namespaceSessionOpener(opts, settings, false))

	rawChoices, err := kube.ListContexts(path)
	if err != nil {
		t.Fatal(err)
	}
	choices := make([]tui.ContextChoice, 0, len(rawChoices))
	for _, c := range rawChoices {
		choices = append(choices, tui.ContextChoice{
			Name:      c.Name,
			Namespace: "",
			Mode:      tui.ScopeAllNamespaces,
			Current:   c.Name == initialBackend.ContextName(),
		})
	}
	workspace.ConfigureContexts(choices, sessionOpener(opts, settings, false))

	drainCmd := func(cmd tea.Cmd) {
		for cmd != nil {
			msg := cmd()
			if msg == nil {
				return
			}
			if batch, ok := msg.(tea.BatchMsg); ok {
				for _, sub := range batch {
					if sub != nil {
						if m := sub(); m != nil {
							_, next := workspace.Update(m)
							if next != nil {
								cmd = next
							}
						}
					}
				}
				return
			}
			_, cmd = workspace.Update(msg)
		}
	}

	// Narrow alpha from --all-namespaces to payments via Ctrl+N.
	_, openNS := workspace.Update(tea.KeyMsg{Type: tea.KeyCtrlN})
	drainCmd(openNS)
	for _, r := range "payments" {
		workspace.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	_, switchNS := workspace.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drainCmd(switchNS)

	mu.Lock()
	if len(podListPaths) == 0 || podListPaths[len(podListPaths)-1] != "/api/v1/namespaces/payments/pods" {
		t.Fatalf("Ctrl+N first LIST used %v, want /api/v1/namespaces/payments/pods", podListPaths)
	}
	beforeReopenCount := len(podListPaths)
	mu.Unlock()

	// Reopen alpha via Ctrl+K -> first HTTP LIST must STILL target /api/v1/namespaces/payments/pods!
	workspace.Update(tea.KeyMsg{Type: tea.KeyCtrlK})
	_, reopenCmd := workspace.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drainCmd(reopenCmd)

	mu.Lock()
	if len(podListPaths) <= beforeReopenCount || podListPaths[len(podListPaths)-1] != "/api/v1/namespaces/payments/pods" {
		t.Fatalf("Ctrl+K reopen first LIST used %v, want /api/v1/namespaces/payments/pods", podListPaths)
	}
	mu.Unlock()

	// Switch away to beta (still all-namespaces -> /api/v1/pods), then back to alpha (remembers payments!).
	workspace.Update(tea.KeyMsg{Type: tea.KeyCtrlK})
	workspace.Update(tea.KeyMsg{Type: tea.KeyDown})
	_, betaCmd := workspace.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drainCmd(betaCmd)
	mu.Lock()
	if podListPaths[len(podListPaths)-1] != "/api/v1/pods" {
		t.Fatalf("beta switch expected /api/v1/pods (all namespaces), got %v", podListPaths)
	}
	mu.Unlock()

	workspace.Update(tea.KeyMsg{Type: tea.KeyCtrlK})
	workspace.Update(tea.KeyMsg{Type: tea.KeyUp})
	_, alphaBackCmd := workspace.Update(tea.KeyMsg{Type: tea.KeyEnter})
	drainCmd(alphaBackCmd)
	mu.Lock()
	if podListPaths[len(podListPaths)-1] != "/api/v1/namespaces/payments/pods" {
		t.Fatalf("returning to alpha lost payments: got %v", podListPaths)
	}
	mu.Unlock()

	// Verify kubeconfig file was never modified.
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != fixture {
		t.Fatal("TUI context/namespace switching modified kubeconfig")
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
