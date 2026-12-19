package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/evan-ctrlai/kubix/internal/core"
)

type nsBackend struct {
	*fakeBackend
	ns        string
	nsNames   []string
	nsLimited bool
	nsErr     error
}

func (b *nsBackend) Namespace() string { return b.ns }
func (b *nsBackend) ListNamespaces(ctx context.Context, limit int) ([]string, bool, error) {
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	if b.nsErr != nil {
		return nil, false, b.nsErr
	}
	return b.nsNames, b.nsLimited, nil
}

func typeText(m *Model, text string) {
	for _, r := range text {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

func TestNamespaceDiscoveryPreservesNavigatedChoice(t *testing.T) {
	for _, removed := range []bool{false, true} {
		b := &recordingScopeBackend{ctxName: "local", ns: "demo", nsNames: []string{"dev-payments", "payments"}}
		m := New(context.Background(), b, &recordingInvestigator{}, false)
		defer m.Close()
		current := []ContextChoice{{Name: "local", Namespace: "demo", Current: true}}
		m.ConfigureContexts(current, func(_ context.Context, scope SessionScope) (Session, error) {
			next := &recordingScopeBackend{ctxName: scope.Context, ns: scope.Namespace}
			return Session{Backend: next, Investigator: &recordingInvestigator{}}, nil
		})
		runCommand(t, m, m.showNamespaces())
		typeText(m, "pay")
		press(m, "down")
		if !strings.Contains(m.namespaceMenuView(), "> dev-payments") {
			t.Fatal("expected navigation to dev-payments")
		}
		want := "dev-payments"
		m.Update(namespaceListMsg{generation: m.namespaceGeneration, names: []string{"abc-payments", "dev-payments", "payments"}})
		if !strings.Contains(m.namespaceMenuView(), "> dev-payments") {
			t.Fatal("discovery moved the highlight to a different namespace")
		}
		if removed {
			m.Update(namespaceListMsg{generation: m.namespaceGeneration, names: []string{"abc-payments"}, limited: true})
			if cmd := press(m, "enter"); cmd != nil || !strings.Contains(m.namespaceMenuView(), "Choose a namespace") {
				t.Fatal("removed selection silently switched to a different scope")
			}
			typeText(m, "ments") // Manual entry outside the limited results.
			want = "payments"
		}
		open := press(m, "enter")
		if open == nil {
			t.Fatalf("could not select namespace %q", want)
		}
		_, refresh := m.Update(open())
		runCommand(t, m, refresh)
		got := m.backend.(*recordingScopeBackend)
		if len(got.listScopes) != 1 || got.listScopes[0] != want || m.contexts[0].Namespace != want ||
			m.contexts[0].Mode != ScopeExplicitNamespace || !strings.Contains(ansi.Strip(m.View()), "local  /  "+want) {
			t.Errorf("want %q, got LISTs %v, remembered %+v", want, got.listScopes, m.contexts[0])
		}
	}
}

func TestNamespaceSwitchClearsStateAndRejectsOldMessages(t *testing.T) {
	b := &nsBackend{fakeBackend: newFakeBackend(), ns: "demo", nsNames: []string{"checkout", "demo", "payments"}}
	old := closingAgent(b.fakeBackend)
	m := New(context.Background(), b, old, false)
	defer m.Close()
	oldCtx := m.ctx
	m.setResources(b.resources)
	m.turns = []turn{{question: "old", answer: "old"}}
	m.asking = true
	m.nextCursor = "old-cursor"
	m.pageHistory = []string{""}
	ag, lg, dg := m.askGeneration, m.listGeneration, m.detailGeneration

	nextBackend := &nsBackend{fakeBackend: newFakeBackend(), ns: "payments"}
	nextAgent := closingAgent(nextBackend.fakeBackend)
	var got SessionScope
	m.ConfigureContexts([]ContextChoice{{Name: "test-context", Namespace: "demo", Current: true}}, func(_ context.Context, req SessionScope) (Session, error) {
		got = req
		return Session{Backend: nextBackend, Investigator: nextAgent}, nil
	})

	cmd := m.showNamespaces()
	if !m.namespaceMenu {
		t.Fatal("namespace menu did not open")
	}
	runCommand(t, m, cmd)
	if len(m.namespaceChoices) != 3 {
		t.Fatalf("expected 3 discovered namespaces, got %v", m.namespaceChoices)
	}

	typeText(m, "payments")
	_, switchCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if switchCmd == nil {
		t.Fatal("enter did not start namespace switch")
	}
	if oldCtx.Err() == nil {
		t.Fatal("old requests not canceled on namespace switch")
	}
	if m.selected != nil || len(m.resources) != 0 || len(m.turns) != 0 || m.asking || m.nextCursor != "" || len(m.pageHistory) != 0 {
		t.Fatal("old session state retained during namespace switch")
	}
	// Late messages from previous namespace must be ignored.
	m.Update(answerMsg{generation: ag, answer: core.Answer{Text: "stale", Resources: b.resources}})
	m.Update(listResultMsg{generation: lg, resources: b.resources})
	m.Update(detailResultMsg{generation: dg, text: "stale"})
	if len(m.resources) != 0 || m.lastAnswer != nil {
		t.Fatal("stale namespace response accepted")
	}

	msg := switchCmd()
	_, refresh := m.Update(msg)
	if m.backend != nextBackend || m.investigator != nextAgent || refresh == nil || m.switching || m.namespaceMenu {
		t.Fatal("namespace switch did not activate new session")
	}
	if got.Context != "test-context" || got.Namespace != "payments" || got.Mode != ScopeExplicitNamespace {
		t.Fatalf("unexpected opener args: %+v", got)
	}
	if m.contexts[0].Namespace != "payments" {
		t.Fatalf("context choice namespace not updated: %q", m.contexts[0].Namespace)
	}
	assertClosed(t, old)
	m.Close()
	assertClosed(t, nextAgent)
}

func TestNamespaceSwitchExplicitTypingWhenListingForbidden(t *testing.T) {
	b := &nsBackend{
		fakeBackend: newFakeBackend(),
		ns:          "demo",
		nsErr:       errors.New("Kubernetes denied this read (403)"),
	}
	m := New(context.Background(), b, &fakeInvestigator{backend: b.fakeBackend}, false)
	defer m.Close()

	opened := ""
	nextBackend := &nsBackend{fakeBackend: newFakeBackend(), ns: "staging-app"}
	nextAgent := closingAgent(nextBackend.fakeBackend)
	m.ConfigureContexts(nil, func(_ context.Context, req SessionScope) (Session, error) {
		if req.Mode != ScopeExplicitNamespace {
			return Session{}, errors.New("expected explicit namespace")
		}
		opened = req.Namespace
		return Session{Backend: nextBackend, Investigator: nextAgent}, nil
	})

	runCommand(t, m, m.showNamespaces())
	if !strings.Contains(m.namespaceNotice, "403") {
		t.Fatalf("expected non-fatal 403 notice, got %q", m.namespaceNotice)
	}

	// Invalid namespace name must be rejected inline without touching the active session.
	typeText(m, "BAD_NS!")
	_, badCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if badCmd != nil || m.backend != b || !strings.Contains(m.namespaceNotice, "Invalid namespace") {
		t.Fatalf("invalid namespace was not rejected inline: cmd=%v notice=%q", badCmd != nil, m.namespaceNotice)
	}

	// Valid explicitly typed namespace succeeds despite 403 listing denial.
	m.namespaceInput.SetValue("staging-app")
	m.namespaceChoice = 0
	_, okCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if okCmd == nil {
		t.Fatal("valid explicit namespace did not trigger switch")
	}
	m.Update(okCmd())
	if opened != "staging-app" || m.backend != nextBackend {
		t.Fatalf("explicit namespace switch failed: opened=%q", opened)
	}
}

func TestNamespaceSwitchAllNamespacesCancelAndFailure(t *testing.T) {
	b := &nsBackend{fakeBackend: newFakeBackend(), ns: "demo", nsNames: []string{"demo"}}
	m := New(context.Background(), b, &fakeInvestigator{backend: b.fakeBackend}, false)
	defer m.Close()

	// Unconfigured namespace switching reports unavailability cleanly.
	m.showNamespaces()
	if m.namespaceMenu || !strings.Contains(m.activity, "unavailable") {
		t.Fatalf("expected unavailable notice, menu=%v activity=%q", m.namespaceMenu, m.activity)
	}

	// Failed switch retains previous backend.
	m.ConfigureContexts(nil, func(context.Context, SessionScope) (Session, error) {
		return Session{}, errors.New("cluster unreachable")
	})
	runCommand(t, m, m.showNamespaces())
	_, failCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // first entry is * (all namespaces)
	m.Update(failCmd())
	if m.backend != b || m.switching || m.namespaceMenu {
		t.Fatal("failed namespace switch did not retain previous backend")
	}

	// Cancelled in-flight switch closes abandoned session and retains previous backend.
	abandoned := closingAgent(newFakeBackend())
	started, release := make(chan struct{}), make(chan struct{})
	result := make(chan tea.Msg, 1)
	m.ConfigureContexts(nil, func(context.Context, SessionScope) (Session, error) {
		close(started)
		<-release
		return Session{Backend: abandoned.backend, Investigator: abandoned}, nil
	})
	runCommand(t, m, m.showNamespaces())
	_, cancelCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	go func() { result <- cancelCmd() }()
	<-started
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	close(release)
	msg := <-result
	assertClosed(t, abandoned)
	m.Update(msg)
	if m.backend != b || m.switching {
		t.Fatal("cancelled namespace switch activated abandoned session")
	}

	// Selecting * (all namespaces) explicitly passes allNamespaces=true.
	allBackend := &nsBackend{fakeBackend: newFakeBackend(), ns: ""}
	allAgent := closingAgent(allBackend.fakeBackend)
	sawAll := false
	m.ConfigureContexts(nil, func(_ context.Context, req SessionScope) (Session, error) {
		sawAll = req.Mode == ScopeAllNamespaces && req.Namespace == ""
		return Session{Backend: allBackend, Investigator: allAgent}, nil
	})
	runCommand(t, m, m.showNamespaces())
	_, allCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m.Update(allCmd())
	if !sawAll || m.backend != allBackend || m.backend.Namespace() != "" {
		t.Fatal("all-namespaces selection did not expand scope")
	}
}

func TestNamespaceMenuViewportBounds(t *testing.T) {
	names := make([]string, 30)
	for i := range names {
		names[i] = fmt.Sprintf("ns-%02d-%s", i, strings.Repeat("a", 50))
	}
	b := &nsBackend{fakeBackend: newFakeBackend(), ns: "default", nsNames: names, nsLimited: true}
	m := New(context.Background(), b, &fakeInvestigator{backend: b.fakeBackend}, false)
	defer m.Close()
	m.ConfigureContexts(nil, func(context.Context, SessionScope) (Session, error) { return Session{}, nil })
	runCommand(t, m, m.showNamespaces())
	for _, size := range [][2]int{{65, 22}, {140, 44}} {
		m.resize(size[0], size[1])
		view := ansi.Strip(m.View())
		lines := strings.Split(view, "\n")
		if len(lines) != size[1] {
			t.Fatalf("size %v: height=%d", size, len(lines))
		}
		for _, line := range lines {
			if ansi.StringWidth(line) > size[0] {
				t.Fatalf("size %v: line overflow %d", size, ansi.StringWidth(line))
			}
		}
		if !strings.Contains(view, "NAMESPACE SCOPE") || !strings.Contains(view, "* (all namespaces)") {
			t.Fatalf("size %v: missing namespace modal content", size)
		}
	}
}
