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
	if s.Mode == ScopeAllNamespaces || s.Namespace == "" {
		return "all namespaces"
	}
	return s.Namespace
}

// ContextChoice is a configured context and its effective namespace scope.
type ContextChoice struct {
	Name, Namespace string
	Mode            ScopeMode
	Current         bool
}

// EffectiveScope returns the scope represented by this context entry.
func (c ContextChoice) EffectiveScope() SessionScope {
	switch c.Mode {
	case ScopeAllNamespaces:
		return SessionScope{Context: c.Name, Mode: ScopeAllNamespaces}
	case ScopeExplicitNamespace:
		return SessionScope{Context: c.Name, Mode: ScopeExplicitNamespace, Namespace: c.Namespace}
	default:
		return SessionScope{Context: c.Name, Mode: ScopeContextDefault, Namespace: c.Namespace}
	}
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

// ConfigureContexts enables in-memory context selection without kubeconfig writes.
func (m *Model) ConfigureContexts(choices []ContextChoice, open SessionOpener) {
	m.contexts = append([]ContextChoice(nil), choices...)
	m.contextScopes = make(map[string]SessionScope, len(choices))
	m.openSession = open
}

func (m *Model) effectiveChoiceScope(c ContextChoice) SessionScope {
	if m.contextScopes != nil {
		if remembered, ok := m.contextScopes[c.Name]; ok {
			return remembered
		}
	}
	return c.EffectiveScope()
}

func syncScopeWithBackend(actualCtx, actualNS string, requested SessionScope) SessionScope {
	if actualNS == "" {
		return SessionScope{Context: actualCtx, Mode: ScopeAllNamespaces}
	}
	mode := ScopeExplicitNamespace
	if requested.Mode == ScopeContextDefault {
		mode = ScopeContextDefault
	}
	return SessionScope{Context: actualCtx, Mode: mode, Namespace: actualNS}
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
		m.contextMenu = false
		if m.switching {
			m.switchGeneration++
			m.switchCancel()
			m.switchCancel = nil
			m.switching = false
			m.pendingNamespaceSwitch = false
			m.pendingSwitchIndex = -1
			m.pendingSwitchScope = SessionScope{}
			m.restoreSession()
			m.activity = "Context switch cancelled; previous context retained"
			return m.refresh()
		}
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
		return m.beginSwitch()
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
				return m.beginSwitch()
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
func (m *Model) beginSwitch() tea.Cmd {
	idx := m.contextChoice
	choice := m.contexts[idx]
	scope := m.effectiveChoiceScope(choice)
	m.pendingRestore = m.snapshotSession()
	m.clearSessionView()
	m.switching = true
	m.pendingNamespaceSwitch = false
	m.pendingSwitchIndex = idx
	m.pendingSwitchScope = scope
	m.switchGeneration++
	ctx, cancel := context.WithCancel(m.rootCtx)
	m.switchCancel = cancel
	generation, open := m.switchGeneration, m.openSession
	m.activity = "Opening context " + oneLine(choice.Name, 100) + "; previous context inactive"
	m.listNotice = "Context switch in progress"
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
	isNamespace := m.pendingNamespaceSwitch
	pendingIdx := m.pendingSwitchIndex
	pendingScope := m.pendingSwitchScope
	m.switching = false
	m.pendingNamespaceSwitch = false
	m.pendingSwitchIndex = -1
	m.pendingSwitchScope = SessionScope{}
	m.contextMenu = false
	m.namespaceMenu = false
	m.namespaceInput.Blur()
	if msg.err != nil || msg.session.Backend == nil || msg.session.Investigator == nil {
		m.switchCancel()
		m.switchCancel = nil
		m.restoreSession()
		if isNamespace {
			m.activity = "Namespace switch failed; previous scope retained (check configuration and access)"
		} else {
			m.activity = "Context switch failed; previous context retained (check configuration and access)"
		}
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

	actualCtx := m.backend.ContextName()
	actualNS := m.backend.Namespace()
	synced := syncScopeWithBackend(actualCtx, actualNS, pendingScope)
	if m.contextScopes == nil {
		m.contextScopes = make(map[string]SessionScope)
	}
	if actualCtx != "" {
		m.contextScopes[actualCtx] = synced
	}
	if pendingScope.Context != "" && pendingScope.Context != actualCtx {
		m.contextScopes[pendingScope.Context] = SessionScope{
			Context:   pendingScope.Context,
			Mode:      synced.Mode,
			Namespace: synced.Namespace,
		}
	}

	if isNamespace {
		matched := false
		for i := range m.contexts {
			if m.contexts[i].Name == actualCtx || (pendingScope.Context != "" && m.contexts[i].Name == pendingScope.Context) {
				m.contexts[i].Namespace = synced.Namespace
				m.contexts[i].Mode = synced.Mode
				matched = true
			}
		}
		if !matched {
			for i := range m.contexts {
				if m.contexts[i].Current {
					m.contexts[i].Namespace = synced.Namespace
					m.contexts[i].Mode = synced.Mode
				}
			}
		}
		m.activity = "Namespace switched; previous conversation and evidence cleared"
	} else {
		for i := range m.contexts {
			m.contexts[i].Current = i == pendingIdx
			if i == pendingIdx {
				m.contexts[i].Namespace = synced.Namespace
				m.contexts[i].Mode = synced.Mode
			}
		}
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
		scope := m.effectiveChoiceScope(c)
		nsDisplay := scope.DisplayNamespace()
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
