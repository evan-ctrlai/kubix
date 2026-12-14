package tui

import (
	"context"
	"errors"
	"fmt"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"kubix/internal/core"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type closingInvestigator struct {
	*fakeInvestigator
	closes atomic.Int32
	closed chan struct{}
}

func (i *closingInvestigator) Close() {
	if i.closes.Add(1) == 1 {
		close(i.closed)
	}
}
func closingAgent(b *fakeBackend) *closingInvestigator {
	return &closingInvestigator{fakeInvestigator: &fakeInvestigator{backend: b}, closed: make(chan struct{})}
}
func assertClosed(t *testing.T, i *closingInvestigator) {
	t.Helper()
	select {
	case <-i.closed:
	case <-time.After(time.Second):
		t.Fatal("investigator not closed")
	}
	if i.closes.Load() != 1 {
		t.Fatal("duplicate close")
	}
}
func TestContextSwitchClearsStateAndRejectsOldMessages(t *testing.T) {
	b := newFakeBackend()
	old := closingAgent(b)
	m := New(context.Background(), b, old, false)
	defer m.Close()
	oldCtx := m.ctx
	m.setResources(b.resources)
	m.turns = []turn{{question: "old", answer: "old"}}
	m.asking = true
	m.nextCursor = "old-cursor"
	m.pageHistory = []string{""}
	m.evidenceMenu = true
	ag, lg, dg := m.askGeneration, m.listGeneration, m.detailGeneration
	next := newFakeBackend()
	a := closingAgent(next)
	m.ConfigureContexts([]ContextChoice{{Name: "next", Namespace: "other"}}, func(context.Context, string) (Session, error) { return Session{next, a}, nil })
	m.showContexts()
	cmd := m.contextKey("enter")
	if oldCtx.Err() == nil {
		t.Fatal("old requests not canceled")
	}
	if m.selected != nil || len(m.resources) != 0 || len(m.turns) != 0 || m.asking || m.nextCursor != "" || len(m.pageHistory) != 0 || m.evidenceMenu {
		t.Fatal("old state retained")
	}
	m.Update(answerMsg{generation: ag, answer: core.Answer{Text: "stale", Resources: b.resources}})
	m.Update(listResultMsg{generation: lg, resources: b.resources})
	m.Update(detailResultMsg{generation: dg, text: "stale"})
	_, progress := m.Update(progressMsg{generation: ag, text: "stale", events: make(chan string)})
	if len(m.resources) != 0 || m.lastAnswer != nil || progress != nil {
		t.Fatal("stale response accepted")
	}
	msg := cmd()
	_, refresh := m.Update(msg)
	if m.backend != next || m.investigator != a || refresh == nil || m.switching {
		t.Fatal("switch failed")
	}
	assertClosed(t, old)
	m.Close()
	m.Close()
	assertClosed(t, a)
}
func TestContextCancelFailureAndAbandonedSuccessCleanup(t *testing.T) {
	m, b, _ := testModel(t)
	m.ConfigureContexts([]ContextChoice{{Name: "next"}}, func(context.Context, string) (Session, error) { return Session{}, errors.New("secret error") })
	m.showContexts()
	m.contextKey("esc")
	if m.contextMenu {
		t.Fatal("menu did not cancel")
	}
	m.showContexts()
	cmd := m.contextKey("enter")
	m.Update(cmd())
	if m.backend != b || m.switching {
		t.Fatal("failed switch lost previous backend")
	}
	a := closingAgent(newFakeBackend())
	release := make(chan struct{})
	started := make(chan struct{})
	result := make(chan tea.Msg, 1)
	m.ConfigureContexts([]ContextChoice{{Name: "next"}}, func(context.Context, string) (Session, error) {
		close(started)
		<-release
		return Session{a.backend, a}, nil
	})
	m.showContexts()
	cmd = m.contextKey("enter")
	go func() { result <- cmd() }()
	<-started
	m.contextKey("esc")
	close(release)
	msg := <-result
	assertClosed(t, a)
	m.Update(msg)
	if m.backend != b || m.switching {
		t.Fatal("late canceled result activated")
	}
	// A completed result that is never delivered must still release on quit.
	a2 := closingAgent(newFakeBackend())
	m.ConfigureContexts([]ContextChoice{{Name: "next"}}, func(context.Context, string) (Session, error) { return Session{a2.backend, a2}, nil })
	m.showContexts()
	cmd = m.contextKey("enter")
	_ = cmd()
	m.Close()
	assertClosed(t, a2)
}

type pageBackend struct {
	*fakeBackend
	cursors []string
}

func (b *pageBackend) ListResourcesPage(_ context.Context, _, _, _ string, limit int, cursor string) core.ResourcePage {
	if limit != 50 {
		panic("unbounded")
	}
	b.cursors = append(b.cursors, cursor)
	if cursor == "" {
		return core.ResourcePage{Result: core.ToolResult{Resources: []core.Resource{fakePod("first")}, Data: map[string]any{"limited": true}}, NextCursor: "page-two"}
	}
	return core.ResourcePage{Result: core.ToolResult{Resources: []core.Resource{fakePod("second")}}}
}
func TestBoundedPageNavigationReplacesRowsAndClearsSelection(t *testing.T) {
	b := &pageBackend{fakeBackend: newFakeBackend()}
	m := New(context.Background(), b, &fakeInvestigator{backend: b.fakeBackend}, false)
	defer m.Close()
	runCommand(t, m, m.refresh())
	if m.nextCursor != "page-two" || len(m.resources) != 1 {
		t.Fatal("first page")
	}
	firstGen := m.listGeneration
	cmd := m.nextPage()
	if m.selected != nil || len(m.resources) != 0 {
		t.Fatal("old selection retained")
	}
	if m.nextPage() != nil {
		t.Fatal("concurrent paging")
	}
	runCommand(t, m, cmd)
	if len(m.resources) != 1 || m.resources[0].Ref.Name != "second" || m.nextCursor != "" {
		t.Fatal("page accumulation")
	}
	m.Update(listResultMsg{generation: firstGen, resources: []core.Resource{fakePod("stale")}})
	if m.resources[0].Ref.Name != "second" {
		t.Fatal("old page accepted")
	}
	runCommand(t, m, m.previousPage())
	if m.resources[0].Ref.Name != "first" || len(m.pageHistory) != 0 {
		t.Fatal("previous page")
	}
	m.pageHistory = make([]string, 100)
	if m.nextPage() != nil {
		t.Fatal("unbounded cursor history")
	}
	runCommand(t, m, m.refresh())
	if len(m.pageHistory) != 0 || m.pageCursor != "" {
		t.Fatal("refresh did not reset")
	}
}

func TestContextMenuViewportAndScope(t *testing.T) {
	m, _, _ := testModel(t)
	choices := make([]ContextChoice, 25)
	for i := range choices {
		choices[i] = ContextChoice{Name: fmt.Sprintf("context-%02d-", i) + strings.Repeat("x", 160), Namespace: ""}
	}
	m.ConfigureContexts(choices, func(context.Context, string) (Session, error) { return Session{}, nil })
	m.showContexts()
	m.contextChoice = 23
	for _, size := range [][2]int{{65, 22}, {140, 44}} {
		m.resize(size[0], size[1])
		view := ansi.Strip(m.View())
		lines := strings.Split(view, "\n")
		if len(lines) != size[1] {
			t.Fatalf("height %d", len(lines))
		}
		for _, l := range lines {
			if ansi.StringWidth(l) > size[0] {
				t.Fatal("overflow")
			}
		}
		if !strings.Contains(view, "> context-23") || !strings.Contains(view, "namespace: all namespaces") {
			t.Fatal("selection or scope missing")
		}
	}
	if path := os.Getenv("KUBIX_CONTEXT_SNAPSHOT_PATH"); path != "" {
		if err := os.WriteFile(path, []byte(m.View()), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
func TestRepeatedContextSwitchCleanup(t *testing.T) {
	b := newFakeBackend()
	initial := closingAgent(b)
	m := New(context.Background(), b, initial, false)
	defer m.Close()
	made := []*closingInvestigator{}
	m.ConfigureContexts([]ContextChoice{{Name: "one"}, {Name: "two"}}, func(context.Context, string) (Session, error) {
		a := closingAgent(newFakeBackend())
		made = append(made, a)
		return Session{a.backend, a}, nil
	})
	for i := 0; i < 4; i++ {
		m.showContexts()
		m.contextChoice = i % 2
		cmd := m.contextKey("enter")
		m.Update(cmd())
	}
	assertClosed(t, initial)
	for _, a := range made[:3] {
		assertClosed(t, a)
	}
	m.Close()
	assertClosed(t, made[3])
}

func TestFailedOrCancelledContextSwitchRestoresSession(t *testing.T) {
	m, b, _ := testModel(t)
	capture := testCapture("keep-me", "original failure line")
	publishCapture(m, capture, "Found original failure [E1].")
	if !m.openCaptured(findAnchor(t, m, "keep-me", "E1").item) {
		t.Fatal("failed to open captured evidence")
	}
	m.prompt.SetValue("draft follow-up")
	wantKind := m.kind

	// Failed switch clears visible state while in flight, then restores previous session.
	m.ConfigureContexts([]ContextChoice{{Name: "broken", Namespace: "other"}}, func(context.Context, string) (Session, error) {
		return Session{}, errors.New("unreachable")
	})
	m.showContexts()
	cmd := m.contextKey("enter")
	if len(m.turns) != 0 || m.captured != nil || m.prompt.Value() != "" {
		t.Fatal("in-flight switch did not blank previous session view")
	}
	m.Update(cmd())
	if m.backend != b || len(m.turns) != 1 || m.captured == nil || m.captured.item.investigation.ID != "keep-me" || m.prompt.Value() != "draft follow-up" || m.kind != wantKind {
		t.Fatalf("failed switch lost previous session: turns=%d captured=%v prompt=%q kind=%s", len(m.turns), m.captured != nil, m.prompt.Value(), m.kind)
	}

	// Cancelled switch also restores the previous session cleanly.
	started := make(chan struct{})
	release := make(chan struct{})
	next := closingAgent(newFakeBackend())
	m.ConfigureContexts([]ContextChoice{{Name: "slow", Namespace: "other"}}, func(context.Context, string) (Session, error) {
		close(started)
		<-release
		return Session{next.backend, next}, nil
	})
	m.showContexts()
	cmd = m.contextKey("enter")
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	<-started
	m.contextKey("esc")
	close(release)
	<-done
	assertClosed(t, next)
	if len(m.turns) != 1 || m.captured == nil || m.captured.item.investigation.ID != "keep-me" || m.prompt.Value() != "draft follow-up" {
		t.Fatal("cancelled switch lost previous session")
	}

	// Successful switch permanently discards the saved snapshot.
	okNext := closingAgent(newFakeBackend())
	m.ConfigureContexts([]ContextChoice{{Name: "ok", Namespace: "other"}}, func(context.Context, string) (Session, error) {
		return Session{okNext.backend, okNext}, nil
	})
	m.showContexts()
	cmd = m.contextKey("enter")
	m.Update(cmd())
	if m.backend != okNext.backend || len(m.turns) != 0 || m.captured != nil || m.pendingRestore != nil {
		t.Fatal("successful switch retained old session data")
	}
}

func TestContextMenuVimKeysAndMouseSelection(t *testing.T) {
	m, _, _ := testModel(t)
	m.resize(120, 36)
	next := closingAgent(newFakeBackend())
	m.ConfigureContexts([]ContextChoice{
		{Name: "ctx-a", Namespace: "ns-a", Current: true},
		{Name: "ctx-b", Namespace: "ns-b"},
		{Name: "ctx-c", Namespace: "ns-c"},
	}, func(_ context.Context, name string) (Session, error) {
		if name != "ctx-b" {
			return Session{}, errors.New("unexpected context")
		}
		return Session{next.backend, next}, nil
	})
	m.showContexts()
	m.contextKey("j")
	m.contextKey("j")
	m.contextKey("k")
	if m.contextChoice != 1 {
		t.Fatalf("context menu j/k choice=%d, want 1", m.contextChoice)
	}
	// Outside click dismisses.
	m.Update(tea.MouseMsg{X: 0, Y: 0, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress})
	if m.contextMenu {
		t.Fatal("outside click did not dismiss context menu")
	}
	// Click second item (ctx-b) to switch.
	m.showContexts()
	area := m.contextRect()
	_, cmd := m.Update(tea.MouseMsg{X: area.x + 4, Y: area.y + 3 + 2, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress})
	if cmd == nil {
		t.Fatal("clicking context item did not start switch")
	}
	m.Update(cmd())
	if m.backend != next.backend {
		t.Fatal("mouse context selection did not activate chosen context")
	}
}

func failedSwitch(t *testing.T, m *Model) tea.Cmd {
	t.Helper()
	m.ConfigureContexts([]ContextChoice{{Name: "broken"}}, func(context.Context, string) (Session, error) {
		return Session{}, errors.New("unavailable")
	})
	m.showContexts()
	_, refresh := m.Update(m.contextKey("enter")())
	return refresh
}

func TestRollbackRevalidatesDraftTargetAndContainer(t *testing.T) {
	m, b, a := testModel(t)
	b.resources = []core.Resource{b.resources[1], b.resources[0]}
	m.setResources(b.resources)
	want := b.resources[1].Ref
	runCommand(t, m, m.inspect("details"))
	m.cycleContainer()
	publishCapture(m, testCapture("saved", "original"), "Original failure [E1].")
	m.openCaptured(findAnchor(t, m, "saved", "E1").item)
	m.setFocus(promptPane)
	m.prompt.SetValue("Why is this pod restarting?")
	refresh := failedSwitch(t, m)
	if press(m, "enter") != nil || m.prompt.Value() == "" {
		t.Fatal("submitted a restored draft before verifying its target")
	}
	b.resources = append([]core.Resource{fakePod("new")}, b.resources...)
	runCommand(t, m, refresh)
	if !sameRef(m.selected, &want) || m.cursor != 2 || !m.containerChosen || m.container != "sidecar" || m.captured == nil {
		t.Fatalf("lost target after refresh: selected=%+v cursor=%d container=%q", m.selected, m.cursor, m.container)
	}
	runCommand(t, m, press(m, "enter"))
	if len(a.selections) != 1 || !sameRef(a.selections[0], &want) {
		t.Fatalf("follow-up used a different Pod: %v", a.selections)
	}
}

func TestRollbackRequiresReselectionAfterReplacement(t *testing.T) {
	m, b, a := testModel(t)
	m.moveCursor(1)
	m.prompt.SetValue("Why is this pod restarting?")
	refresh := failedSwitch(t, m)
	b.resources[1].Ref.UID = "replacement"
	runCommand(t, m, refresh)
	if m.selected != nil || m.cursor != -1 || press(m, "enter") != nil || m.prompt.Value() == "" {
		t.Fatal("a different Pod inherited the original draft")
	}
	press(m, "esc")
	press(m, "j")
	press(m, "/")
	runCommand(t, m, press(m, "enter"))
	if len(a.selections) != 1 || !sameRef(a.selections[0], &b.resources[0].Ref) {
		t.Fatal("explicit reselection did not unblock the draft")
	}
}

func TestCancelledSwitchRestoresPageAndResolvesInterruptedTurn(t *testing.T) {
	b := &pageBackend{fakeBackend: newFakeBackend()}
	m := New(context.Background(), b, &fakeInvestigator{backend: b.fakeBackend}, false)
	defer m.Close()
	runCommand(t, m, m.refresh())
	runCommand(t, m, m.nextPage())
	m.askQuestion("Why is this pod restarting?")
	oldGen := m.askGeneration
	m.prompt.SetValue("next question")
	m.ConfigureContexts([]ContextChoice{{Name: "other"}}, func(context.Context, string) (Session, error) { return Session{}, nil })
	m.showContexts()
	m.contextKey("enter")
	runCommand(t, m, m.contextKey("esc"))
	m.Update(answerMsg{generation: oldGen, answer: core.Answer{Text: "stale"}})
	if m.asking || len(m.turns) != 1 || !strings.Contains(strings.ToLower(m.turns[0].answer), "cancel") || m.prompt.Value() != "next question" {
		t.Fatalf("interrupted turn or draft not recovered: %+v", m.turns)
	}
	if m.selected == nil || m.selected.Name != "second" || m.pageCursor != "page-two" || len(m.pageHistory) != 1 {
		t.Fatalf("lost current page: %v", b.cursors)
	}
	runCommand(t, m, m.previousPage())
	if m.selected == nil || m.selected.Name != "first" {
		t.Fatal("lost previous page")
	}
}

func TestContextMenuIgnoresHiddenRowsAndFrame(t *testing.T) {
	m, _, _ := testModel(t)
	m.ConfigureContexts([]ContextChoice{{Name: "one"}, {Name: "two"}}, func(context.Context, string) (Session, error) { return Session{}, nil })
	m.showContexts()
	for _, size := range [][2]int{{64, 30}, {100, 21}, {65, 22}} {
		m.resize(size[0], size[1])
		r := m.contextRect()
		xs := []int{r.x, r.x + 1, r.x + r.w - 2, r.x + r.w - 1}
		if size[0] < 65 || size[1] < 22 {
			xs = append(xs, r.x+4)
			if press(m, "enter") != nil || m.switching {
				t.Fatal("Enter activated a hidden context")
			}
		}
		for _, x := range xs {
			_, cmd := m.Update(tea.MouseMsg{X: x, Y: r.y + 5, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress})
			if cmd != nil || m.switching || !m.contextMenu || m.contextChoice != 0 {
				t.Fatalf("inactive click selected a context at width/height %v x=%d", size, x)
			}
		}
	}
}

type switchBackend struct {
	*fakeBackend
	page    core.ResourcePage
	reads   int
	started chan struct{}
}

func (b *switchBackend) ListResourcesPage(ctx context.Context, kind, ns, query string, limit int, cursor string) core.ResourcePage {
	if kind != "pods" || ns != b.Namespace() || query != "" || limit != 50 || cursor != "" {
		panic("unexpected initial read")
	}
	b.reads++
	if b.started != nil {
		close(b.started)
		<-ctx.Done()
	}
	return b.page
}

func TestCancelDuringFirstReadIgnoresLatePage(t *testing.T) {
	m, old, _ := testModel(t)
	next := &switchBackend{fakeBackend: newFakeBackend(), started: make(chan struct{})}
	next.page.Result.Resources = []core.Resource{fakePod("stale")}
	a := closingAgent(next.fakeBackend)
	m.ConfigureContexts([]ContextChoice{{Name: "other"}}, func(context.Context, string) (Session, error) {
		return Session{next, a}, nil
	})
	m.showContexts()
	cmd := m.contextKey("enter")
	result := make(chan tea.Msg, 1)
	go func() { result <- cmd() }()
	select {
	case <-next.started:
	case <-time.After(time.Second):
		t.Fatal("new context did not start its first read")
	}
	runCommand(t, m, press(m, "esc"))
	select {
	case msg := <-result:
		_, late := m.Update(msg)
		runCommand(t, m, late)
	case <-time.After(time.Second):
		t.Fatal("cancel did not interrupt first read")
	}
	assertClosed(t, a)
	if m.backend != old || m.selected == nil || m.selected.Name != old.resources[0].Ref.Name || m.contexts[0].Current {
		t.Fatal("late first page replaced the original session")
	}
}

func TestContextSwitchChecksFirstReadBeforeDiscardingSession(t *testing.T) {
	for _, failure := range []string{"unreachable", "unauthorized"} {
		t.Run(failure, func(t *testing.T) {
			m, old, _ := testModel(t)
			m.prompt.SetValue("saved")
			next := &switchBackend{fakeBackend: newFakeBackend(), page: core.ResourcePage{Result: core.ErrorResult("list_resources", failure)}}
			a := closingAgent(next.fakeBackend)
			m.ConfigureContexts([]ContextChoice{{Name: "other"}}, func(context.Context, string) (Session, error) {
				return Session{next, a}, nil
			})
			m.showContexts()
			_, refresh := m.Update(m.contextKey("enter")())
			runCommand(t, m, refresh)
			if m.backend != old || m.prompt.Value() != "saved" || next.reads != 1 || m.contexts[0].Current {
				t.Fatal("discarded old session before validating new context")
			}
			assertClosed(t, a)
		})
	}
}

func TestSwitchReusesFirstPageAndAllowsRestrictedContext(t *testing.T) {
	for _, forbidden := range []bool{false, true} {
		m, _, _ := testModel(t)
		next := &switchBackend{fakeBackend: newFakeBackend()}
		next.page = core.ResourcePage{Result: core.ToolResult{Resources: []core.Resource{fakePod("new")}}, NextCursor: "next"}
		if forbidden {
			next.page = core.ResourcePage{Result: core.ErrorResult("list_resources", "denied"), Forbidden: true}
		}
		m.ConfigureContexts([]ContextChoice{{Name: "new"}}, func(context.Context, string) (Session, error) {
			return Session{next, closingAgent(next.fakeBackend)}, nil
		})
		m.showContexts()
		_, refresh := m.Update(m.contextKey("enter")())
		runCommand(t, m, refresh)
		if m.backend != next || next.reads != 1 || !m.contexts[0].Current || m.listLoading {
			t.Fatalf("switch did not reuse first read: reads=%d forbidden=%v", next.reads, forbidden)
		}
		if forbidden {
			if m.selected != nil || !strings.Contains(m.listNotice, "denied") {
				t.Fatal("restricted context lost its access notice")
			}
		} else if m.selected == nil || m.selected.Name != "new" || m.nextCursor != "next" {
			t.Fatal("lost first page or continuation")
		}
	}
}
