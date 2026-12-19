package tui

import (
	"context"
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/evan-ctrlai/kubix/internal/core"
)

// NamespaceSessionOpener constructs an independent session for the current
// context with a new namespace scope. Empty namespace with allNamespaces=true
// explicitly expands scope across all namespaces.
type NamespaceSessionOpener func(ctx context.Context, contextName, namespace string, allNamespaces bool) (Session, error)

type namespaceListMsg struct {
	generation uint64
	names      []string
	limited    bool
	err        string
}

type namespaceEntry struct {
	label         string
	namespace     string
	allNamespaces bool
	custom        bool
}

// ConfigureNamespaces enables in-memory namespace switching without kubeconfig writes.
func (m *Model) ConfigureNamespaces(open NamespaceSessionOpener) {
	m.openNamespace = open
}

func newNamespaceInput() textinput.Model {
	in := textinput.New()
	in.Placeholder = "Filter or type a namespace…"
	in.Prompt = "› "
	in.CharLimit = 63
	return in
}

func (m *Model) showNamespaces() tea.Cmd {
	if m.openNamespace == nil {
		m.activity = "Namespace switching unavailable in this session"
		return nil
	}
	m.kindMenu = false
	m.evidenceMenu = false
	m.contextMenu = false
	m.help = false
	m.namespaceMenu = true
	m.namespaceChoice = 0
	m.namespaceNotice = ""
	m.namespaceLimited = false
	m.namespaceChoices = nil
	m.namespaceInput.SetValue("")
	m.prompt.Blur()
	focusCmd := m.namespaceInput.Focus()

	if m.namespaceCancel != nil {
		m.namespaceCancel()
		m.namespaceCancel = nil
	}
	lister, ok := m.backend.(core.NamespaceLister)
	if !ok {
		m.namespaceLoading = false
		return focusCmd
	}
	m.namespaceGeneration++
	gen := m.namespaceGeneration
	ctx, cancel := context.WithCancel(m.ctx)
	m.namespaceCancel = cancel
	m.namespaceLoading = true
	return tea.Batch(focusCmd, listNamespacesCommand(ctx, lister, gen))
}

func listNamespacesCommand(ctx context.Context, lister core.NamespaceLister, generation uint64) tea.Cmd {
	return func() (msg tea.Msg) {
		defer func() {
			if recover() != nil {
				msg = namespaceListMsg{generation: generation, err: "Namespace listing failed"}
			}
		}()
		names, limited, err := lister.ListNamespaces(ctx, 100)
		errText := ""
		if err != nil {
			errText = oneLine(err.Error(), 250)
		}
		return namespaceListMsg{generation: generation, names: names, limited: limited, err: errText}
	}
}

func (m *Model) handleNamespaceList(msg namespaceListMsg) {
	if msg.generation != m.namespaceGeneration || !m.namespaceMenu {
		return
	}
	m.namespaceLoading = false
	m.namespaceChoices = append([]string(nil), msg.names...)
	m.namespaceLimited = msg.limited
	if msg.err != "" {
		m.namespaceNotice = "Discovery unavailable (" + msg.err + "); type a namespace and press Enter"
	} else if msg.limited {
		m.namespaceNotice = fmt.Sprintf("Showing first %d namespaces (bounded); type any namespace directly", len(msg.names))
	}
	entries := m.namespaceEntries()
	if m.namespaceChoice >= len(entries) {
		m.namespaceChoice = max(0, len(entries)-1)
	}
}

func (m *Model) closeNamespaceMenu() tea.Cmd {
	m.namespaceMenu = false
	m.namespaceLoading = false
	m.namespaceInput.Blur()
	if m.namespaceCancel != nil {
		m.namespaceCancel()
		m.namespaceCancel = nil
	}
	if m.focus == promptPane {
		return m.prompt.Focus()
	}
	return nil
}

func (m *Model) namespaceEntries() []namespaceEntry {
	typed := strings.TrimSpace(m.namespaceInput.Value())
	lower := strings.ToLower(typed)
	entries := []namespaceEntry{}
	exact := false
	if lower == "" || lower == "*" || strings.Contains("all namespaces", lower) {
		label := "* (all namespaces)"
		if m.backend.Namespace() == "" {
			label += " (current)"
		}
		entries = append(entries, namespaceEntry{label: label, allNamespaces: true})
	}
	for _, name := range m.namespaceChoices {
		if lower != "" && !strings.Contains(strings.ToLower(name), lower) {
			continue
		}
		if name == typed {
			exact = true
		}
		label := name
		if name == m.backend.Namespace() {
			label += " (current)"
		}
		entries = append(entries, namespaceEntry{label: label, namespace: name})
	}
	if typed != "" && typed != "*" && !exact {
		custom := namespaceEntry{label: fmt.Sprintf("Use namespace %q", typed), namespace: typed, custom: true}
		entries = append([]namespaceEntry{custom}, entries...)
	}
	return entries
}

func (m *Model) namespaceKey(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()
	if key == "esc" {
		if m.switching {
			m.namespaceMenu = false
			m.namespaceInput.Blur()
			m.switchGeneration++
			m.switchCancel()
			m.switchCancel = nil
			m.switching = false
			m.pendingNamespaceSwitch = false
			m.pendingSwitchIndex = -1
			m.pendingSwitchScope = SessionScope{}
			m.restoreSession()
			m.activity = "Namespace switch cancelled; previous scope retained"
			return m.refresh()
		}
		return m.closeNamespaceMenu()
	}
	if m.switching {
		return nil
	}
	entries := m.namespaceEntries()
	switch key {
	case "up":
		if len(entries) > 0 {
			m.namespaceChoice = (m.namespaceChoice + len(entries) - 1) % len(entries)
		}
		return nil
	case "down":
		if len(entries) > 0 {
			m.namespaceChoice = (m.namespaceChoice + 1) % len(entries)
		}
		return nil
	case "enter":
		if len(entries) == 0 {
			return nil
		}
		choice := entries[min(m.namespaceChoice, len(entries)-1)]
		if !choice.allNamespaces && !validNamespaceLabel(choice.namespace) {
			m.namespaceNotice = "Invalid namespace: use lowercase letters, digits, and '-' (1–63 chars)"
			return nil
		}
		return m.beginNamespaceSwitch(choice.namespace, choice.allNamespaces)
	}
	prev := m.namespaceInput.Value()
	var cmd tea.Cmd
	m.namespaceInput, cmd = m.namespaceInput.Update(msg)
	if m.namespaceInput.Value() != prev {
		m.namespaceChoice = 0
		if strings.HasPrefix(m.namespaceNotice, "Invalid namespace") {
			m.namespaceNotice = ""
		}
	}
	return cmd
}

func (m *Model) beginNamespaceSwitch(namespace string, allNamespaces bool) tea.Cmd {
	contextName := m.backend.ContextName()
	reqScope := SessionScope{Context: contextName, Mode: ScopeExplicitNamespace, Namespace: namespace}
	if allNamespaces {
		reqScope = SessionScope{Context: contextName, Mode: ScopeAllNamespaces}
	}
	m.pendingRestore = m.snapshotSession()
	m.clearSessionView()
	m.namespaceMenu = true
	m.namespaceInput.Blur()
	m.switching = true
	m.pendingNamespaceSwitch = true
	m.pendingSwitchIndex = -1
	m.pendingSwitchScope = reqScope
	m.switchGeneration++
	ctx, cancel := context.WithCancel(m.rootCtx)
	m.switchCancel = cancel
	generation, open := m.switchGeneration, m.openNamespace
	scopeLabel := namespace
	if allNamespaces {
		scopeLabel = "all namespaces"
	}
	m.activity = "Switching namespace to " + oneLine(scopeLabel, 100) + "; previous scope inactive"
	m.listNotice = "Namespace switch in progress"
	return func() (msg tea.Msg) {
		defer func() {
			if recover() != nil {
				msg = sessionResultMsg{generation: generation, err: fmt.Errorf("namespace initialization failed")}
			}
		}()
		session, err := open(ctx, contextName, namespace, allNamespaces)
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

func (m *Model) namespaceMenuView() string {
	current := m.backend.Namespace()
	if current == "" {
		current = "all namespaces"
	}
	maxLine := max(10, min(m.width-12, 80))
	lines := []string{
		"NAMESPACE SCOPE · " + oneLine(m.backend.ContextName(), 40),
		"Current: " + oneLine(current, 40) + " · Enter switches · Esc cancels",
	}
	if m.switching {
		lines = append(lines, "Opening namespace scope; Esc cancels")
		return strings.Join(lines, "\n")
	}
	lines = append(lines, m.namespaceInput.View())
	if m.namespaceLoading {
		lines = append(lines, "Loading namespaces (bounded)…")
	} else if m.namespaceNotice != "" {
		lines = append(lines, oneLine(m.namespaceNotice, maxLine))
	}
	entries := m.namespaceEntries()
	maxRows := 7
	start := max(0, m.namespaceChoice-2)
	if start+maxRows > len(entries) {
		start = max(0, len(entries)-maxRows)
	}
	end := min(len(entries), start+maxRows)
	for i := start; i < end; i++ {
		prefix := "  "
		if i == m.namespaceChoice {
			prefix = "> "
		}
		lines = append(lines, prefix+oneLine(entries[i].label, maxLine))
	}
	return strings.Join(lines, "\n")
}

// validNamespaceLabel matches Kubernetes DNS-1123 label rules without pulling
// apimachinery into the TUI package.
func validNamespaceLabel(name string) bool {
	if len(name) == 0 || len(name) > 63 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !alnum && c != '-' {
			return false
		}
		if (i == 0 || i == len(name)-1) && !alnum {
			return false
		}
	}
	return true
}
