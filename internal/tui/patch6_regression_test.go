package tui

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/evan-ctrlai/kubix/internal/core"
)

type recordingScopeBackend struct {
	ctxName    string
	ns         string
	nsNames    []string
	mu         sync.Mutex
	listScopes []string
	listKinds  []string
}

func (b *recordingScopeBackend) ContextName() string { return b.ctxName }
func (b *recordingScopeBackend) Namespace() string   { return b.ns }
func (b *recordingScopeBackend) ListNamespaces(ctx context.Context, limit int) ([]string, bool, error) {
	return b.nsNames, false, nil
}
func (b *recordingScopeBackend) ListResources(ctx context.Context, kind, namespace, query string, limit int) core.ToolResult {
	b.mu.Lock()
	b.listScopes = append(b.listScopes, namespace)
	b.listKinds = append(b.listKinds, kind)
	b.mu.Unlock()
	return core.ToolResult{Resources: []core.Resource{fakePod("pod-in-"+namespace, "app")}}
}
func (b *recordingScopeBackend) GetResource(ctx context.Context, kind, namespace, name string) core.ToolResult {
	return core.ToolResult{Resources: []core.Resource{fakePod(name, "app")}}
}
func (b *recordingScopeBackend) PodLogs(ctx context.Context, namespace, pod, container string, previous bool) core.ToolResult {
	return core.ToolResult{Data: map[string]any{"logs": "ok"}}
}
func (b *recordingScopeBackend) lastListNamespace() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.listScopes) == 0 {
		return "<none>"
	}
	return b.listScopes[len(b.listScopes)-1]
}

type kindSwitchBackend struct {
	mu            sync.Mutex
	pods          []core.Resource
	deployments   []core.Resource
	failDeploy    bool
	delayDeploy   chan struct{}
	deployStarted chan struct{}
	getCalls      []core.ResourceRef
	logCalls      []core.ResourceRef
	listKinds     []string
}

func (b *kindSwitchBackend) ContextName() string { return "kind-ctx" }
func (b *kindSwitchBackend) Namespace() string   { return "payments" }
func (b *kindSwitchBackend) ListResources(ctx context.Context, kind, namespace, query string, limit int) core.ToolResult {
	b.mu.Lock()
	b.listKinds = append(b.listKinds, kind)
	failDeploy := b.failDeploy
	delay := b.delayDeploy
	started := b.deployStarted
	pods := append([]core.Resource(nil), b.pods...)
	deps := append([]core.Resource(nil), b.deployments...)
	b.mu.Unlock()

	if kind == "deployments" {
		if started != nil {
			select {
			case <-started:
			default:
				close(started)
			}
		}
		if delay != nil {
			select {
			case <-delay:
			case <-ctx.Done():
				return core.ToolResult{Errors: []string{"cancelled"}}
			}
		}
		if failDeploy {
			return core.ToolResult{Errors: []string{"Kubernetes denied deployments read (403)"}}
		}
		return core.ToolResult{Resources: deps}
	}
	if kind == "jobs" {
		return core.ToolResult{Resources: nil}
	}
	return core.ToolResult{Resources: pods}
}
func (b *kindSwitchBackend) GetResource(ctx context.Context, kind, namespace, name string) core.ToolResult {
	b.mu.Lock()
	b.getCalls = append(b.getCalls, core.ResourceRef{Kind: kind, Namespace: namespace, Name: name})
	b.mu.Unlock()
	return core.ToolResult{Resources: []core.Resource{{Ref: core.ResourceRef{Kind: kind, Namespace: namespace, Name: name, UID: "u-" + name}, Status: "Running", Details: map[string]any{"name": name}}}}
}
func (b *kindSwitchBackend) PodLogs(ctx context.Context, namespace, pod, container string, previous bool) core.ToolResult {
	b.mu.Lock()
	b.logCalls = append(b.logCalls, core.ResourceRef{Kind: "pods", Namespace: namespace, Name: pod})
	b.mu.Unlock()
	return core.ToolResult{Data: map[string]any{"logs": "pod log line"}}
}

type recordingInvestigator struct {
	mu           sync.Mutex
	investigated []core.ResourceRef
	asked        []string
}

func (r *recordingInvestigator) ModeLabel() string { return "Evidence-only" }
func (r *recordingInvestigator) Ask(ctx context.Context, question string, selected *core.ResourceRef, onEvent func(string)) core.Answer {
	r.mu.Lock()
	r.asked = append(r.asked, question)
	if selected != nil {
		r.investigated = append(r.investigated, *selected)
	}
	r.mu.Unlock()
	return core.Answer{Text: "ok"}
}
func (r *recordingInvestigator) Investigate(ctx context.Context, target core.ResourceRef, container string, onEvent func(string)) core.Answer {
	r.mu.Lock()
	r.investigated = append(r.investigated, target)
	r.mu.Unlock()
	return core.Answer{Text: "investigated " + target.Kind + "/" + target.Name}
}

func TestR13KindSwitchClearsStaleRowsAndBlocksWrongResourceActions(t *testing.T) {
	for _, path := range []string{"keyboard_cycle_K", "kind_menu"} {
		t.Run(path, func(t *testing.T) {
			b := &kindSwitchBackend{
				pods: []core.Resource{
					{Ref: core.ResourceRef{Kind: "pods", Namespace: "payments", Name: "checkout-pod-1", UID: "pod-uid-1"}, Status: "CrashLoopBackOff"},
				},
				deployments: []core.Resource{
					{Ref: core.ResourceRef{Kind: "deployments", Namespace: "payments", Name: "checkout-api", UID: "dep-uid-1"}, Status: "Available"},
				},
			}
			inv := &recordingInvestigator{}
			m := New(context.Background(), b, inv, false)
			defer m.Close()

			// Initial load selects the Pod.
			runCommand(t, m, m.refresh())
			if m.selected == nil || m.selected.Kind != "pods" || m.selected.Name != "checkout-pod-1" {
				t.Fatalf("expected initial pod selected, got %+v", m.selected)
			}
			stalePodListGen := m.listGeneration
			stalePodDetailGen := m.detailGeneration

			// Request Deployments with delayed error + 0 rows.
			b.mu.Lock()
			b.failDeploy = true
			b.delayDeploy = make(chan struct{})
			b.deployStarted = make(chan struct{})
			b.mu.Unlock()

			var switchCmd tea.Cmd
			if path == "keyboard_cycle_K" {
				switchCmd = press(m, "K")
			} else {
				m.openKindMenu()
				m.kindChoice = 1 // deployments
				switchCmd = m.chooseKind()
			}
			if switchCmd == nil {
				t.Fatal("kind switch did not issue list command")
			}

			// Start delayed list in background.
			deployMsgCh := make(chan tea.Msg, 1)
			go func() { deployMsgCh <- switchCmd() }()
			<-b.deployStarted

			// DURING LOADING: heading shows Deployments, no stale Pod rows, no wrong-resource actions!
			view := ansi.Strip(m.View())
			if !strings.Contains(view, "Deployments") {
				t.Fatalf("expected Deployments heading during load")
			}
			if strings.Contains(view, "checkout-pod-1") {
				t.Fatalf("stale Pod row visible under Deployments heading while loading")
			}
			for _, key := range []string{"enter", "d", "l", "p", "i"} {
				if cmd := press(m, key); cmd != nil {
					runCommand(t, m, cmd)
				}
			}
			b.mu.Lock()
			if len(b.getCalls) != 0 || len(b.logCalls) != 0 {
				t.Fatalf("during loading, stale Pod action hit backend: gets=%+v logs=%+v", b.getCalls, b.logCalls)
			}
			b.mu.Unlock()
			inv.mu.Lock()
			if len(inv.investigated) != 0 || len(inv.asked) != 0 {
				t.Fatalf("during loading, stale Pod investigate hit backend: inv=%+v asked=%+v", inv.investigated, inv.asked)
			}
			inv.mu.Unlock()

			// Late previous Pod list and detail responses must be rejected while loading.
			m.Update(listResultMsg{generation: stalePodListGen, resources: b.pods})
			m.Update(detailResultMsg{generation: stalePodDetailGen, ref: b.pods[0].Ref, text: "late pod yaml"})
			if len(m.resources) != 0 || m.selected != nil || strings.Contains(m.detailText, "late pod yaml") {
				t.Fatalf("late Pod response corrupted pending Deployments view: len=%d sel=%+v detail=%q", len(m.resources), m.selected, m.detailText)
			}

			// Finish Deployments load with error + zero rows.
			close(b.delayDeploy)
			m.Update(<-deployMsgCh)
			if m.listLoading {
				t.Fatal("listLoading stuck true after error")
			}
			if len(m.resources) != 0 || m.selected != nil {
				t.Fatalf("after Deployments error, stale rows/selection remained: len=%d sel=%+v", len(m.resources), m.selected)
			}
			if !strings.Contains(m.listNotice, "403") {
				t.Fatalf("expected 403 error in listNotice, got %q", m.listNotice)
			}

			// AFTER FAILURE: Enter, logs, previous logs, and investigate must NOT target old Pod!
			for _, key := range []string{"enter", "d", "l", "p", "i"} {
				if cmd := press(m, key); cmd != nil {
					runCommand(t, m, cmd)
				}
			}
			b.mu.Lock()
			if len(b.getCalls) != 0 || len(b.logCalls) != 0 {
				t.Fatalf("after Deployments failure, stale Pod action hit backend: gets=%+v logs=%+v", b.getCalls, b.logCalls)
			}
			b.mu.Unlock()
			inv.mu.Lock()
			if len(inv.investigated) != 0 || len(inv.asked) != 0 {
				t.Fatalf("after Deployments failure, stale Pod investigate hit backend: inv=%+v asked=%+v", inv.investigated, inv.asked)
			}
			inv.mu.Unlock()

			// Late previous Pod list response after failure must also be rejected.
			m.Update(listResultMsg{generation: stalePodListGen, resources: b.pods})
			if len(m.resources) != 0 || m.selected != nil {
				t.Fatalf("late Pod list accepted after Deployments failure")
			}

			// Successful retry (Ctrl+R) loads Deployments and binds actions to the Deployment.
			b.mu.Lock()
			b.failDeploy = false
			b.delayDeploy = nil
			b.deployStarted = nil
			b.mu.Unlock()
			runCommand(t, m, press(m, "ctrl+r"))
			if len(m.resources) != 1 || m.selected == nil || m.selected.Kind != "deployments" || m.selected.Name != "checkout-api" {
				t.Fatalf("retry did not load Deployment: len=%d sel=%+v", len(m.resources), m.selected)
			}
			runCommand(t, m, press(m, "enter"))
			if cmd := press(m, "l"); cmd != nil {
				runCommand(t, m, cmd)
			}
			runCommand(t, m, press(m, "i"))
			b.mu.Lock()
			if len(b.getCalls) != 1 || b.getCalls[0].Kind != "deployments" || b.getCalls[0].Name != "checkout-api" {
				t.Fatalf("expected single GetResource for Deployment, got %+v", b.getCalls)
			}
			if len(b.logCalls) != 0 {
				t.Fatalf("logs key on Deployment should not call PodLogs, got %+v", b.logCalls)
			}
			b.mu.Unlock()
			inv.mu.Lock()
			if len(inv.investigated) != 1 || inv.investigated[0].Kind != "deployments" || inv.investigated[0].Name != "checkout-api" {
				t.Fatalf("expected Investigate on Deployment, got %+v", inv.investigated)
			}
			inv.mu.Unlock()

			// Same-kind refresh failure preserves existing Deployment rows (recovery intact).
			b.mu.Lock()
			b.failDeploy = true
			b.mu.Unlock()
			runCommand(t, m, press(m, "ctrl+r"))
			if len(m.resources) != 1 || m.selected == nil || m.selected.Name != "checkout-api" {
				t.Fatalf("same-kind refresh failure erased existing Deployment rows: len=%d sel=%+v", len(m.resources), m.selected)
			}
			if !strings.Contains(m.listNotice, "403") {
				t.Fatalf("same-kind refresh failure hid error notice: %q", m.listNotice)
			}

			// Switching to an empty resource kind (0 resources, 0 errors) must NOT stay stuck on "Loading Jobs…".
			m.openKindMenu()
			m.kindChoice = 4 // jobs
			runCommand(t, m, m.chooseKind())
			if len(m.resources) != 0 || m.selected != nil {
				t.Fatalf("empty jobs kind expected 0 resources and nil selection, got len=%d sel=%+v", len(m.resources), m.selected)
			}
			if strings.Contains(m.detailText, "Loading") || m.detailText != "No resources to inspect." {
				t.Fatalf("empty resource kind left inspector stuck on loading: detailText=%q", m.detailText)
			}
			// Ctrl+R on empty kind must also keep "No resources to inspect.".
			runCommand(t, m, press(m, "ctrl+r"))
			if m.detailText != "No resources to inspect." {
				t.Fatalf("Ctrl+R on empty resource kind left unexpected detailText=%q", m.detailText)
			}
		})
	}
}

func TestR06PickerScopeRememberedAndSynchronizedAcrossSwitches(t *testing.T) {
	// Helper opener that mirrors cli.sessionOpener using per-context kubeconfig defaults.
	ctxDefaults := map[string]string{
		"prod":    "prod-default",
		"staging": "staging-default",
		"broken":  "broken-default",
	}

	makeFakeSession := func(req SessionScope, failCtx string) (Session, error) {
		if req.Context == failCtx {
			return Session{}, errors.New("cluster unreachable")
		}
		var effNS string
		switch req.Mode {
		case ScopeAllNamespaces:
			effNS = ""
		case ScopeExplicitNamespace:
			effNS = req.Namespace
		default:
			effNS = ctxDefaults[req.Context]
			if effNS == "" {
				effNS = "default"
			}
		}
		nb := &recordingScopeBackend{ctxName: req.Context, ns: effNS, nsNames: []string{"default", "payments", "ops", "prod-default", "staging-default"}}
		return Session{Backend: nb, Investigator: &recordingInvestigator{}}, nil
	}

	t.Run("start under --all-namespaces, narrow to payments via Ctrl+N, reopen via Ctrl+K, switch away and back", func(t *testing.T) {
		initial := &recordingScopeBackend{ctxName: "prod", ns: "", nsNames: []string{"default", "payments", "ops"}}
		m := New(context.Background(), initial, &recordingInvestigator{}, false)
		defer m.Close()

		var openedScopes []SessionScope
		m.ConfigureNamespaces(func(_ context.Context, ctxName, ns string, all bool) (Session, error) {
			req := SessionScope{Context: ctxName, Mode: ScopeExplicitNamespace, Namespace: ns}
			if all {
				req = SessionScope{Context: ctxName, Mode: ScopeAllNamespaces}
			}
			openedScopes = append(openedScopes, req)
			return makeFakeSession(req, "")
		})
		m.ConfigureContexts([]ContextChoice{
			{Name: "prod", Namespace: "", Mode: ScopeAllNamespaces, Current: true},
			{Name: "staging", Namespace: "", Mode: ScopeAllNamespaces},
		}, func(_ context.Context, req SessionScope) (Session, error) {
			openedScopes = append(openedScopes, req)
			return makeFakeSession(req, "")
		})

		// 1. Narrow prod to payments via Ctrl+N.
		runCommand(t, m, m.showNamespaces())
		typeText(m, "payments")
		_, nsCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		_, refreshCmd := m.Update(nsCmd())
		runCommand(t, m, refreshCmd)
		if m.backend.Namespace() != "payments" || m.backend.(*recordingScopeBackend).lastListNamespace() != "payments" {
			t.Fatalf("Ctrl+N did not open payments: ns=%q list=%q", m.backend.Namespace(), m.backend.(*recordingScopeBackend).lastListNamespace())
		}

		// 2. Open Ctrl+K picker: prod shows payments, staging still shows all namespaces.
		m.showContexts()
		picker := ansi.Strip(m.View())
		if !strings.Contains(picker, "namespace: payments") || !strings.Contains(picker, "namespace: all namespaces") {
			t.Fatalf("picker did not show expected per-context scopes: %s", picker)
		}

		// 3. Reopen prod via Ctrl+K -> displayed scope AND first LIST both use payments!
		cmd := m.contextKey("enter")
		_, refreshCmd = m.Update(cmd())
		runCommand(t, m, refreshCmd)
		got := m.backend.(*recordingScopeBackend)
		if last := openedScopes[len(openedScopes)-1]; last.Context != "prod" || last.Mode != ScopeExplicitNamespace || last.Namespace != "payments" {
			t.Fatalf("Ctrl+K reopen requested wrong scope: %+v", last)
		}
		if got.Namespace() != "payments" || got.lastListNamespace() != "payments" {
			t.Fatalf("Ctrl+K reopen lost payments scope: backend=%q firstList=%q", got.Namespace(), got.lastListNamespace())
		}
		if !strings.Contains(ansi.Strip(m.View()), "prod  /  payments") {
			t.Fatalf("header scope did not display payments")
		}

		// 4. Switch away to staging (still ScopeAllNamespaces).
		m.showContexts()
		m.contextKey("down")
		cmd = m.contextKey("enter")
		_, refreshCmd = m.Update(cmd())
		runCommand(t, m, refreshCmd)
		got = m.backend.(*recordingScopeBackend)
		if last := openedScopes[len(openedScopes)-1]; last.Context != "staging" || last.Mode != ScopeAllNamespaces || last.Namespace != "" {
			t.Fatalf("staging switch requested wrong scope: %+v", last)
		}
		if got.Namespace() != "" || got.lastListNamespace() != "" {
			t.Fatalf("staging switch did not preserve all-namespaces: backend=%q firstList=%q", got.Namespace(), got.lastListNamespace())
		}

		// 5. Switch BACK to prod -> remembers payments in picker, opener, and first LIST!
		m.showContexts()
		m.contextKey("up")
		picker = ansi.Strip(m.View())
		if !strings.Contains(picker, "namespace: payments") {
			t.Fatalf("picker forgot remembered namespace payments for prod: %s", picker)
		}
		cmd = m.contextKey("enter")
		_, refreshCmd = m.Update(cmd())
		runCommand(t, m, refreshCmd)
		got = m.backend.(*recordingScopeBackend)
		if last := openedScopes[len(openedScopes)-1]; last.Context != "prod" || last.Mode != ScopeExplicitNamespace || last.Namespace != "payments" {
			t.Fatalf("switching back to prod requested wrong scope: %+v", last)
		}
		if got.Namespace() != "payments" || got.lastListNamespace() != "payments" {
			t.Fatalf("switching back to prod lost payments: backend=%q firstList=%q", got.Namespace(), got.lastListNamespace())
		}
	})

	t.Run("context default vs explicit namespace vs intentional all-namespaces and failed/cancelled switch", func(t *testing.T) {
		initial := &recordingScopeBackend{ctxName: "prod", ns: "prod-default", nsNames: []string{"default", "payments", "ops"}}
		m := New(context.Background(), initial, &recordingInvestigator{}, false)
		defer m.Close()

		var opened []SessionScope
		failBroken := true
		m.ConfigureNamespaces(func(_ context.Context, ctxName, ns string, all bool) (Session, error) {
			req := SessionScope{Context: ctxName, Mode: ScopeExplicitNamespace, Namespace: ns}
			if all {
				req = SessionScope{Context: ctxName, Mode: ScopeAllNamespaces}
			}
			opened = append(opened, req)
			return makeFakeSession(req, "")
		})
		m.ConfigureContexts([]ContextChoice{
			{Name: "prod", Namespace: "prod-default", Mode: ScopeContextDefault, Current: true},
			{Name: "staging", Namespace: "staging-default", Mode: ScopeContextDefault},
			{Name: "broken", Namespace: "broken-default", Mode: ScopeContextDefault},
		}, func(_ context.Context, req SessionScope) (Session, error) {
			opened = append(opened, req)
			failName := ""
			if failBroken {
				failName = "broken"
			}
			return makeFakeSession(req, failName)
		})

		// Switch to staging using ScopeContextDefault -> resolves staging-default.
		m.showContexts()
		m.contextKey("down")
		cmd := m.contextKey("enter")
		_, refreshCmd := m.Update(cmd())
		runCommand(t, m, refreshCmd)
		got := m.backend.(*recordingScopeBackend)
		if last := opened[len(opened)-1]; last.Context != "staging" || last.Mode != ScopeContextDefault {
			t.Fatalf("expected ScopeContextDefault for staging, got %+v", last)
		}
		if got.Namespace() != "staging-default" || got.lastListNamespace() != "staging-default" {
			t.Fatalf("context default failed on staging: backend=%q list=%q", got.Namespace(), got.lastListNamespace())
		}

		// Intentionally expand staging to all namespaces via Ctrl+N (* is first entry).
		runCommand(t, m, m.showNamespaces())
		_, nsCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		_, refreshCmd = m.Update(nsCmd())
		runCommand(t, m, refreshCmd)
		got = m.backend.(*recordingScopeBackend)
		if got.Namespace() != "" || got.lastListNamespace() != "" {
			t.Fatalf("intentional all-namespaces selection failed: backend=%q list=%q", got.Namespace(), got.lastListNamespace())
		}

		// Reopen staging via Ctrl+K -> remains ScopeAllNamespaces (not reset to staging-default).
		m.showContexts()
		cmd = m.contextKey("enter")
		_, refreshCmd = m.Update(cmd())
		runCommand(t, m, refreshCmd)
		got = m.backend.(*recordingScopeBackend)
		if last := opened[len(opened)-1]; last.Context != "staging" || last.Mode != ScopeAllNamespaces {
			t.Fatalf("reopening staging did not preserve intentional ScopeAllNamespaces: %+v", last)
		}
		if got.Namespace() != "" || got.lastListNamespace() != "" {
			t.Fatalf("reopening staging lost all-namespaces: backend=%q list=%q", got.Namespace(), got.lastListNamespace())
		}

		// Narrow prod via explicit namespace then try switching to broken (fails) -> previous session & scope preserved!
		m.showContexts()
		m.contextKey("up") // prod (still ScopeContextDefault -> prod-default)
		cmd = m.contextKey("enter")
		_, refreshCmd = m.Update(cmd())
		runCommand(t, m, refreshCmd)
		if last := opened[len(opened)-1]; last.Context != "prod" || last.Mode != ScopeContextDefault {
			t.Fatalf("prod lost ScopeContextDefault: %+v", last)
		}
		runCommand(t, m, m.showNamespaces())
		typeText(m, "ops")
		_, nsCmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		_, refreshCmd = m.Update(nsCmd())
		runCommand(t, m, refreshCmd)
		prevBackend := m.backend.(*recordingScopeBackend)
		if prevBackend.Namespace() != "ops" {
			t.Fatalf("expected ops on prod, got %q", prevBackend.Namespace())
		}

		// Attempt failed switch to broken context.
		m.showContexts()
		m.contextKey("down") // staging
		m.contextKey("down") // broken
		failCmd := m.contextKey("enter")
		_, refreshCmd = m.Update(failCmd())
		runCommand(t, m, refreshCmd)
		if m.backend != prevBackend || m.backend.ContextName() != "prod" || m.backend.Namespace() != "ops" {
			t.Fatalf("failed switch corrupted active session: ctx=%q ns=%q", m.backend.ContextName(), m.backend.Namespace())
		}
		if prevBackend.lastListNamespace() != "ops" {
			t.Fatalf("post-failure refresh used wrong namespace: %q", prevBackend.lastListNamespace())
		}
		// Picker still marks prod current with ops and staging with all namespaces!
		m.showContexts()
		if m.contextChoice != 0 || m.contexts[0].Namespace != "ops" || m.contexts[1].Mode != ScopeAllNamespaces {
			t.Fatalf("failed switch corrupted picker state: choice=%d contexts=%+v", m.contextChoice, m.contexts)
		}
		// Late stale sessionResultMsg from an older switch generation is rejected.
		late := &recordingScopeBackend{ctxName: "broken", ns: "broken-default"}
		m.Update(sessionResultMsg{generation: m.switchGeneration - 1, session: Session{Backend: late, Investigator: &recordingInvestigator{}}})
		if m.backend != prevBackend {
			t.Fatalf("late sessionResultMsg overwrote active backend")
		}
	})

	t.Run("displayed choice synchronizes with successful backend resolution", func(t *testing.T) {
		initial := &recordingScopeBackend{ctxName: "prod", ns: "default"}
		m := New(context.Background(), initial, &recordingInvestigator{}, false)
		defer m.Close()

		// Context choice initially displays "stale-hint", backend resolves to "resolved-ns".
		resolved := &recordingScopeBackend{ctxName: "staging", ns: "resolved-ns"}
		m.ConfigureContexts([]ContextChoice{
			{Name: "prod", Namespace: "default", Mode: ScopeContextDefault, Current: true},
			{Name: "staging", Namespace: "stale-hint", Mode: ScopeContextDefault},
		}, func(_ context.Context, req SessionScope) (Session, error) {
			return Session{Backend: resolved, Investigator: &recordingInvestigator{}}, nil
		})
		m.showContexts()
		m.contextKey("down")
		cmd := m.contextKey("enter")
		_, refreshCmd := m.Update(cmd())
		runCommand(t, m, refreshCmd)
		if m.contexts[1].Namespace != "resolved-ns" || !m.contexts[1].Current {
			t.Fatalf("picker did not synchronize with backend namespace: %+v", m.contexts[1])
		}
		if resolved.lastListNamespace() != "resolved-ns" {
			t.Fatalf("first LIST did not use synchronized backend namespace: %q", resolved.lastListNamespace())
		}
	})

	t.Run("explicit namespace startup scope and cancelled switch preserve remembered scopes", func(t *testing.T) {
		initial := &recordingScopeBackend{ctxName: "prod", ns: "billing", nsNames: []string{"billing", "payments"}}
		m := New(context.Background(), initial, &recordingInvestigator{}, false)
		defer m.Close()

		started := make(chan struct{})
		release := make(chan struct{})
		var opened []SessionScope
		abandoned := closingAgent(newFakeBackend())
		m.ConfigureContexts([]ContextChoice{
			{Name: "prod", Namespace: "billing", Mode: ScopeExplicitNamespace, Current: true},
			{Name: "staging", Namespace: "billing", Mode: ScopeExplicitNamespace},
		}, func(_ context.Context, req SessionScope) (Session, error) {
			opened = append(opened, req)
			if req.Context == "staging" && len(opened) == 1 {
				close(started)
				<-release
				return Session{Backend: abandoned.backend, Investigator: abandoned}, nil
			}
			return makeFakeSession(req, "")
		})

		// Start switch to staging and cancel mid-flight with Esc -> prod/billing retained.
		m.showContexts()
		m.contextKey("down")
		cancelCmd := m.contextKey("enter")
		done := make(chan tea.Msg, 1)
		go func() { done <- cancelCmd() }()
		<-started
		m.contextKey("esc")
		close(release)
		lateMsg := <-done
		assertClosed(t, abandoned)
		m.Update(lateMsg)
		if m.backend != initial || m.backend.Namespace() != "billing" || !m.contexts[0].Current {
			t.Fatalf("cancelled switch corrupted active explicit scope: ctx=%q ns=%q", m.backend.ContextName(), m.backend.Namespace())
		}

		// Now switch to staging cleanly -> preserves startup explicit namespace "billing" and first LIST uses "billing".
		m.showContexts()
		m.contextKey("down")
		okCmd := m.contextKey("enter")
		_, refreshCmd := m.Update(okCmd())
		runCommand(t, m, refreshCmd)
		got := m.backend.(*recordingScopeBackend)
		if last := opened[len(opened)-1]; last.Context != "staging" || last.Mode != ScopeExplicitNamespace || last.Namespace != "billing" {
			t.Fatalf("explicit startup scope not forwarded: %+v", last)
		}
		if got.Namespace() != "billing" || got.lastListNamespace() != "billing" {
			t.Fatalf("explicit startup scope mismatch: backend=%q list=%q", got.Namespace(), got.lastListNamespace())
		}
	})
}
