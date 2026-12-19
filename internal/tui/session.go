package tui

import (
	"context"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/evan-ctrlai/kubix/internal/core"
)

// sessionSnapshot preserves the previous context's session-local conversation
// and captured evidence while a switch is in flight, so a failed or canceled
// switch does not destroy the user's work on the retained context.
type sessionSnapshot struct {
	turns         []turn
	lastAnswer    *core.Answer
	discovered    []core.ResourceRef
	kind          string
	captured      *capturedEvidence
	detailText    string
	inspectorMode string
	promptValue   string
}

// ScopeMode distinguishes how a context's namespace scope was selected:
// kubeconfig context default, an explicit named namespace, or all namespaces.
type ScopeMode int

const (
	ScopeContextDefault ScopeMode = iota
	ScopeExplicitNamespace
	ScopeAllNamespaces
)

// SessionScope identifies the exact context and namespace scope to open.
type SessionScope struct {
	Context   string
	Mode      ScopeMode
	Namespace string
}

// DisplayNamespace returns the operator-facing label for this scope.
func (s SessionScope) DisplayNamespace() string {
	if s.Mode == ScopeAllNamespaces {
		return "all namespaces"
	}
	return s.Namespace
}

func (s SessionScope) matches(b core.Backend) bool {
	if s.Context == "" || b.ContextName() != s.Context || b.Namespace() != s.Namespace {
		return false
	}
	if s.Mode == ScopeAllNamespaces {
		return s.Namespace == ""
	}
	return s.Namespace != "" && (s.Mode == ScopeContextDefault || s.Mode == ScopeExplicitNamespace)
}

// ContextChoice is a configured context and its effective namespace scope.
type ContextChoice struct {
	Name, Namespace string
	Mode            ScopeMode
	Current         bool
}

// EffectiveScope returns the scope represented by this context entry.
func (c ContextChoice) EffectiveScope() SessionScope {
	if c.Mode == ScopeAllNamespaces {
		c.Namespace = ""
	}
	return SessionScope{Context: c.Name, Mode: c.Mode, Namespace: c.Namespace}
}

// Session couples the backend and investigator for exactly one context.
type Session struct {
	Backend      core.Backend
	Investigator core.Investigator
}
type SessionOpener func(context.Context, SessionScope) (Session, error)
type sessionResultMsg struct {
	generation uint64
	session    Session
	err        error
}

// ConfigureContexts enables both pickers. With no discovered contexts the
// operator can still change namespaces within the active context.
func (m *Model) ConfigureContexts(choices []ContextChoice, open SessionOpener) {
	m.contexts = append([]ContextChoice(nil), choices...)
	m.openSession = open
}

func (m *Model) showContexts() {
	if m.openSession == nil || len(m.contexts) == 0 {
		m.activity = "Context switching unavailable in this session"
		return
	}
	m.kindMenu = false
	m.evidenceMenu = false
	m.namespaceMenu = false
	m.namespaceInput.Blur()
	m.help = false
	m.contextMenu = true
	for i, c := range m.contexts {
		if c.Current {
			m.contextChoice = i
		}
	}
}
func (m *Model) contextKey(key string) tea.Cmd {
	if key == "esc" {
		if m.switching {
			return m.finishSwitch(sessionResultMsg{generation: m.switchGeneration, err: context.Canceled})
		}
		m.contextMenu = false
		return nil
	}
	if m.switching {
		return nil
	}
	switch key {
	case "up", "k":
		m.contextChoice = (m.contextChoice + len(m.contexts) - 1) % len(m.contexts)
	case "down", "j":
		m.contextChoice = (m.contextChoice + 1) % len(m.contexts)
	case "enter":
		return m.beginSwitch(m.contexts[m.contextChoice].EffectiveScope())
	}
	return nil
}
func (m *Model) contextRect() rect {
	w := min(m.width-4, 100)
	h := min(m.height-4, 15)
	return rect{x: (m.width - w) / 2, y: 2, w: w, h: h}
}
func (m *Model) contextWindow() (int, int) {
	start := max(0, m.contextChoice-2)
	end := min(len(m.contexts), start+5)
	return start, end
}
func (m *Model) contextMouse(msg tea.MouseMsg) tea.Cmd {
	switch msg.Button {
	case tea.MouseButtonWheelUp:
		if len(m.contexts) > 0 {
			m.contextChoice = (m.contextChoice + len(m.contexts) - 1) % len(m.contexts)
		}
	case tea.MouseButtonWheelDown:
		if len(m.contexts) > 0 {
			m.contextChoice = (m.contextChoice + 1) % len(m.contexts)
		}
	case tea.MouseButtonLeft:
		if msg.Action != tea.MouseActionPress {
			return nil
		}
		area := m.contextRect()
		if !area.contains(msg.X, msg.Y) {
			m.contextMenu = false
			return nil
		}
		start, end := m.contextWindow()
		// Border (1) + header lines (2); each context entry occupies 2 rows.
		row := msg.Y - area.y - 3
		if row >= 0 {
			idx := start + row/2
			if idx >= start && idx < end {
				m.contextChoice = idx
				return m.beginSwitch(m.contexts[idx].EffectiveScope())
			}
		}
	}
	return nil
}
func (m *Model) snapshotSession() *sessionSnapshot {
	snap := &sessionSnapshot{
		turns:         append([]turn(nil), m.turns...),
		lastAnswer:    m.lastAnswer,
		discovered:    append([]core.ResourceRef(nil), m.discovered...),
		kind:          m.kind,
		detailText:    m.detailText,
		inspectorMode: m.inspectorMode,
		promptValue:   m.prompt.Value(),
	}
	if m.captured != nil {
		copied := *m.captured
		snap.captured = &copied
	}
	return snap
}
func (m *Model) restoreSession() {
	snap := m.pendingRestore
	m.pendingRestore = nil
	if snap == nil {
		return
	}
	m.turns = snap.turns
	m.lastAnswer = snap.lastAnswer
	m.discovered = snap.discovered
	if snap.kind != "" {
		m.kind = snap.kind
		m.syncKindChoice()
	}
	m.prompt.SetValue(snap.promptValue)
	if snap.captured != nil {
		m.captured = snap.captured
		m.inspectorMode = snap.inspectorMode
		m.setFormattedDetail(snap.detailText)
	}
	m.renderConversation(false)
}
func (m *Model) clearSessionView() {
	m.cancel()
	m.ctx, m.cancel = context.WithCancel(m.rootCtx)
	m.askGeneration++
	m.listGeneration++
	m.detailGeneration++
	m.asking = false
	m.listLoading = false
	m.resources = nil
	m.selected = nil
	m.cursor = -1
	m.tableTop = 0
	m.turns = nil
	m.lastAnswer = nil
	m.discovered = nil
	m.containers = nil
	m.container = ""
	m.containerChosen = false
	m.captured = nil
	m.citationAnchors = nil
	m.evidenceItems = nil
	m.evidenceMenu = false
	m.evidenceChoice = 0
	m.evidenceTop = 0
	m.kindMenu = false
	m.namespaceLoading = false
	m.namespaceChoices = nil
	m.namespaceGeneration++
	if m.namespaceCancel != nil {
		m.namespaceCancel()
		m.namespaceCancel = nil
	}
	m.kind = "pods"
	m.kindChoice = 0
	m.inspectorMode = "details"
	m.pageCursor = ""
	m.nextCursor = ""
	m.pageHistory = nil
	m.prompt.SetValue("")
	m.setDetail("Select a resource to inspect it.")
	m.renderConversation(false)
	m.conversation.GotoTop()
}
func (m *Model) beginSwitch(scope SessionScope) tea.Cmd {
	m.pendingRestore = m.snapshotSession()
	m.clearSessionView()
	m.switching = true
	m.pendingSwitchScope = scope
	m.switchGeneration++
	ctx, cancel := context.WithCancel(m.rootCtx)
	m.switchCancel = cancel
	generation, open := m.switchGeneration, m.openSession
	if m.namespaceMenu {
		m.namespaceInput.Blur()
		m.activity = "Switching namespace to " + oneLine(scope.DisplayNamespace(), 100) + "; previous scope inactive"
		m.listNotice = "Namespace switch in progress"
	} else {
		m.activity = "Opening context " + oneLine(scope.Context, 100) + "; previous context inactive"
		m.listNotice = "Context switch in progress"
	}
	return func() (msg tea.Msg) {
		defer func() {
			if recover() != nil {
				msg = sessionResultMsg{generation: generation, err: fmt.Errorf("context initialization failed")}
			}
		}()
		session, err := open(ctx, scope)
		if session.Investigator != nil {
			go func() {
				<-ctx.Done()
				if closer, ok := session.Investigator.(interface{ Close() }); ok {
					closer.Close()
				}
			}()
		}
		return sessionResultMsg{generation, session, err}
	}
}
func (m *Model) finishSwitch(msg sessionResultMsg) tea.Cmd {
	if !m.switching || msg.generation != m.switchGeneration {
		return nil
	}
	isNamespace := m.namespaceMenu
	scope := m.pendingSwitchScope
	m.switching = false
	m.pendingSwitchScope = SessionScope{}
	m.contextMenu = false
	m.namespaceMenu = false
	m.namespaceInput.Blur()
	// Never adopt a different scope and then refresh it. Until this check
	// passes, only the previous backend is allowed to issue a LIST.
	var failure string
	switch {
	case msg.err == context.Canceled:
		failure = "Switch cancelled. Previous scope retained."
	case msg.err != nil || msg.session.Investigator == nil || msg.session.Backend == nil:
		failure = "Switch failed. Previous scope retained. Check configuration and access."
	case !scope.matches(msg.session.Backend):
		failure = "Opened scope differed from the selection. Previous scope retained."
	}
	if failure != "" {
		m.switchCancel()
		m.switchCancel = nil
		m.restoreSession()
		m.activity = failure
		return m.refresh()
	}
	m.pendingRestore = nil
	if m.activeSessionCancel != nil {
		m.activeSessionCancel()
	}
	m.activeSessionCancel = m.switchCancel
	m.switchCancel = nil
	m.backend = msg.session.Backend
	m.investigator = msg.session.Investigator

	for i := range m.contexts {
		c := &m.contexts[i]
		c.Current = c.Name == scope.Context
		if c.Current {
			c.Namespace, c.Mode = scope.Namespace, scope.Mode
		}
	}
	if isNamespace {
		m.activity = "Namespace switched; previous conversation and evidence cleared"
	} else {
		m.activity = "Context switched; previous conversation and evidence cleared"
	}
	return m.refresh()
}
func (m *Model) contextMenuView() string {
	area := m.contextRect()
	innerW := max(10, area.w-4)
	lines := []string{
		cyanStyle.Render("CONTEXT / NAMESPACE"),
		mutedStyle.Render("↑/↓/j/k choose · Enter opens · Esc cancels"),
	}
	if m.switching {
		lines = append(lines, limeStyle.Render("Opening selection; Esc cancels"))
	}
	start, end := m.contextWindow()
	for i := start; i < end; i++ {
		c := m.contexts[i]
		nsDisplay := c.EffectiveScope().DisplayNamespace()
		prefix := "  "
		nameStyle := lipgloss.NewStyle().Foreground(textColor)
		nsStyle := mutedStyle
		if i == m.contextChoice {
			prefix = "> "
			nameStyle = lipgloss.NewStyle().Foreground(cyan).Background(selectedBG).Bold(true)
			nsStyle = lipgloss.NewStyle().Foreground(textColor).Background(selectedBG)
		}
		current := ""
		if c.Current {
			current = " (current)"
		}
		nameLine := prefix + oneLine(c.Name, max(10, min(m.width-12, 80))) + current
		nsLine := "  namespace: " + oneLine(nsDisplay, max(10, min(m.width-18, 70)))
		lines = append(lines, nameStyle.Render(fitLine(nameLine, innerW)), nsStyle.Render(fitLine(nsLine, innerW)))
	}
	return strings.Join(lines, "\n")
}
func (m *Model) clearPageSelection() {
	if m.detailCancel != nil {
		m.detailCancel()
	}
	m.detailGeneration++
	m.resources = nil
	m.selected = nil
	m.cursor = -1
	m.tableTop = 0
	m.captured = nil
	m.containers = nil
	m.container = ""
	m.containerChosen = false
	m.setDetail("Select a resource on this page.")
}
func (m *Model) nextPage() tea.Cmd {
	if m.listLoading || m.nextCursor == "" {
		return nil
	}
	if len(m.pageHistory) >= 100 {
		m.listNotice = "Page history limit reached; Ctrl+R restarts browsing"
		return nil
	}
	m.pageHistory = append(m.pageHistory, m.pageCursor)
	m.pageCursor = m.nextCursor
	m.nextCursor = ""
	m.clearPageSelection()
	return m.loadPage()
}
func (m *Model) previousPage() tea.Cmd {
	if m.listLoading || len(m.pageHistory) == 0 {
		return nil
	}
	n := len(m.pageHistory) - 1
	m.pageCursor = m.pageHistory[n]
	m.pageHistory = m.pageHistory[:n]
	m.nextCursor = ""
	m.clearPageSelection()
	return m.loadPage()
}
