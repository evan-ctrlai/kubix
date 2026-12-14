package tui

import (
	"context"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"kubix/internal/core"
)

// sessionSnapshot preserves the previous context's session-local conversation
// and captured evidence while a switch is in flight, so a failed or canceled
// switch does not destroy the user's work on the retained context.
type sessionSnapshot struct {
	turns         []turn
	lastAnswer    *core.Answer
	discovered    []core.ResourceRef
	kind          string
	pageCursor    string
	pageHistory   []string
	selection     *sessionSelection
	captured      *capturedEvidence
	detailText    string
	inspectorMode string
	promptValue   string
}

// A saved target is not a live selection until the retained backend confirms
// its UID. In particular, a Pod may have been replaced under the same name.
type sessionSelection struct {
	ref             core.ResourceRef
	containers      []string
	container       string
	containerChosen bool
	hasDraft        bool
}

// ContextChoice is a configured context and its effective namespace scope.
type ContextChoice struct {
	Name, Namespace string
	Current         bool
}

// Session couples the backend and investigator for exactly one context.
type Session struct {
	Backend      core.Backend
	Investigator core.Investigator
}
type SessionOpener func(context.Context, string) (Session, error)
type sessionResultMsg struct {
	generation uint64
	session    Session
	firstPage  core.ResourcePage
	err        error
}

// ConfigureContexts enables in-memory context selection without kubeconfig writes.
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
			m.restoreSession()
			m.activity = "Context switch cancelled; previous context retained"
			return m.loadPage()
		}
		return nil
	}
	if m.switching || !m.workspaceVisible() {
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
	if !m.workspaceVisible() {
		return nil
	}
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
		// Exclude the frame, horizontal padding and two header lines.
		items := rect{area.x + 2, area.y + 3, area.w - 4, 2 * (end - start)}
		if items.contains(msg.X, msg.Y) {
			m.contextChoice = start + (msg.Y-items.y)/2
			return m.beginSwitch()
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
		pageCursor:    m.pageCursor,
		pageHistory:   m.pageHistory,
		selection:     m.pendingSelection,
		detailText:    m.detailText,
		inspectorMode: m.inspectorMode,
		promptValue:   m.prompt.Value(),
	}
	if m.asking && len(snap.turns) > 0 {
		snap.turns[len(snap.turns)-1].answer = "Investigation cancelled by context switch."
	}
	if m.selected != nil {
		snap.selection = &sessionSelection{
			ref: *m.selected, containers: m.containers, container: m.container,
			containerChosen: m.containerChosen, hasDraft: m.prompt.Value() != "",
		}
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
	m.pageCursor, m.pageHistory = snap.pageCursor, snap.pageHistory
	m.pendingSelection = snap.selection
	if snap.kind != "" {
		m.kind = snap.kind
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
	m.pendingSelection = nil
	m.cursor = -1
	m.tableTop = 0
	m.table.SetRows(nil)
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
	choice := m.contexts[m.contextChoice]
	m.pendingRestore = m.snapshotSession()
	m.clearSessionView()
	m.switching = true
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
		session, err := open(ctx, choice.Name)
		if session.Investigator != nil {
			go func() {
				<-ctx.Done()
				if closer, ok := session.Investigator.(interface{ Close() }); ok {
					closer.Close()
				}
			}()
		}
		if err == nil {
			err = ctx.Err()
		}
		result := sessionResultMsg{generation: generation, session: session, err: err}
		if err != nil || session.Backend == nil || session.Investigator == nil {
			return result
		}
		// Creating a client is local. Keep the old session until the first
		// bounded Pod list succeeds or the API explicitly denies that read.
		page := readPage(ctx, session.Backend, "pods", session.Backend.Namespace(), "")
		if err := ctx.Err(); err != nil {
			result.err = err
			return result
		}
		if len(page.Result.Errors) > 0 && len(page.Result.Resources) == 0 && !page.Forbidden {
			result.err = fmt.Errorf("initial context read failed")
			return result
		}
		result.firstPage = page
		return result
	}
}
func (m *Model) finishSwitch(msg sessionResultMsg) tea.Cmd {
	if !m.switching || msg.generation != m.switchGeneration {
		return nil
	}
	m.switching = false
	m.contextMenu = false
	if msg.err != nil || msg.session.Backend == nil || msg.session.Investigator == nil {
		m.switchCancel()
		m.switchCancel = nil
		m.restoreSession()
		m.activity = "Context switch failed; previous context retained (check configuration and access)"
		return m.loadPage()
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
		m.contexts[i].Current = i == m.contextChoice
	}
	m.activity = "Context switched; previous conversation and evidence cleared"
	m.listGeneration++
	m.listLoading = true
	m.listNotice = "Loading pods…"
	initial := pageResult(m.listGeneration, msg.firstPage)
	return func() tea.Msg { return initial }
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
		if c.Namespace == "" {
			c.Namespace = "all namespaces"
		}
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
		nsLine := "  namespace: " + oneLine(c.Namespace, max(10, min(m.width-18, 70)))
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
	m.table.SetRows(nil)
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
