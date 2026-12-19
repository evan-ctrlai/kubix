package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/evan-ctrlai/kubix/internal/core"
)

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
}

func newNamespaceInput() textinput.Model {
	in := textinput.New()
	in.Placeholder = "Filter or type a namespace…"
	in.Prompt = "› "
	in.CharLimit = 63
	return in
}

func (m *Model) showNamespaces() tea.Cmd {
	if m.openSession == nil {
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
	before := m.namespaceEntries()
	m.namespaceLoading = false
	m.namespaceChoices = append([]string(nil), msg.names...)
	m.namespaceLimited = msg.limited
	if msg.err != "" {
		m.namespaceNotice = "Discovery unavailable (" + msg.err + "); type a namespace and press Enter"
	} else if msg.limited {
		m.namespaceNotice = fmt.Sprintf("Showing first %d namespaces (bounded); type any namespace directly", len(msg.names))
	}
	if i := m.namespaceChoice; i >= 0 && i < len(before) {
		// Discovery may reorder rows. A missing selection must be chosen again.
		m.namespaceChoice = slices.IndexFunc(m.namespaceEntries(), func(e namespaceEntry) bool {
			return e.namespace == before[i].namespace && e.allNamespaces == before[i].allNamespaces
		})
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
	if typed != "" && typed != "*" {
		entries = append(entries, namespaceEntry{label: fmt.Sprintf("Use namespace %q", typed), namespace: typed})
	}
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
		label := name
		if name == m.backend.Namespace() {
			label += " (current)"
		}
		if name == typed {
			entries[0].label = label
			continue
		}
		entries = append(entries, namespaceEntry{label: label, namespace: name})
	}
	return entries
}

func (m *Model) namespaceKey(msg tea.KeyMsg) tea.Cmd {
	key := msg.String()
	if key == "esc" {
		if m.switching {
			return m.finishSwitch(sessionResultMsg{generation: m.switchGeneration, err: context.Canceled})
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
			m.namespaceChoice = (max(0, m.namespaceChoice) + len(entries) - 1) % len(entries)
		}
		return nil
	case "down":
		if len(entries) > 0 {
			m.namespaceChoice = (m.namespaceChoice + 1) % len(entries)
		}
		return nil
	case "enter":
		if m.namespaceChoice < 0 || m.namespaceChoice >= len(entries) {
			return nil
		}
		choice := entries[m.namespaceChoice]
		if !choice.allNamespaces && !validNamespaceLabel(choice.namespace) {
			m.namespaceNotice = "Invalid namespace: use lowercase letters, digits, and '-' (1–63 chars)"
			return nil
		}
		scope := SessionScope{Context: m.backend.ContextName(), Mode: ScopeExplicitNamespace, Namespace: choice.namespace}
		if choice.allNamespaces {
			scope.Mode = ScopeAllNamespaces
		}
		return m.beginSwitch(scope)
	}
	return m.updateNamespaceInput(msg)
}

func (m *Model) updateNamespaceInput(msg tea.Msg) tea.Cmd {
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
	if m.namespaceChoice < 0 {
		lines = append(lines, "Selection no longer listed. Choose a namespace.")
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
