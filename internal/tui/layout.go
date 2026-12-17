package tui

import (
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// The renderer and mouse handling share these screen coordinates.
type rect struct{ x, y, w, h int }

func (r rect) contains(x, y int) bool {
	return x >= r.x && y >= r.y && x < r.x+r.w && y < r.y+r.h
}

type workspaceLayout struct {
	roomy                                                         bool
	drawer, resources, inspector                                  rect
	conversation, prompt, resourceRows, kindSelector, kindOptions rect
	buttons                                                       [3]rect
	container, detail                                             rect
	toolbarHeight, selectionHeight, buttonHeight                  int
}

func (m *Model) resize(width, height int) {
	m.width, m.height = max(1, width), max(1, height)
	l := workspaceLayout{roomy: width >= 110 && height >= 32, toolbarHeight: 1, selectionHeight: 1, buttonHeight: 1}
	m.bodyY = 2
	bottomGap := 0
	if l.roomy {
		m.bodyY = 4 // Three header rows and one workspace gutter.
		bottomGap = 1
		l.toolbarHeight, l.selectionHeight, l.buttonHeight = 3, 2, 3
	}
	if m.demo {
		m.bodyY++
	}
	m.bodyHeight = max(8, m.height-m.bodyY-1-bottomGap)
	if m.drawerOpen {
		m.drawerWidth = max(24, min(56, (m.width-3)*34/100))
		if m.width-3-m.drawerWidth < 28 {
			m.drawerWidth = max(20, m.width-3-28)
		}
		m.mainWidth = max(20, m.width-3-m.drawerWidth)
	} else {
		m.drawerWidth = 0
		m.mainWidth = max(20, m.width-2)
	}
	m.resourceHeight = max(7, (m.bodyHeight-1)*2/5)
	m.inspectorHeight = max(7, m.bodyHeight-m.resourceHeight-1)
	l.resources = rect{1, m.bodyY, m.mainWidth, m.resourceHeight}
	l.inspector = rect{1, m.bodyY + m.resourceHeight + 1, m.mainWidth, m.inspectorHeight}
	if m.drawerOpen {
		l.drawer = rect{2 + m.mainWidth, m.bodyY, m.drawerWidth, m.bodyHeight}
		l.conversation = rect{l.drawer.x + 2, m.bodyY + 4, max(1, m.drawerWidth-6), max(1, m.bodyHeight-11)}
		l.prompt = rect{l.drawer.x + 2, m.bodyY + m.bodyHeight - 5, max(1, m.drawerWidth-4), 3}
		m.prompt.Width = max(1, l.prompt.w-5) // Leading space, prompt glyph, and the box edges.
		m.conversation.Width, m.conversation.Height = l.conversation.w, l.conversation.h
	}

	tableWidth := max(1, m.mainWidth-2)
	rowCount := max(1, m.resourceHeight-l.toolbarHeight-4)
	l.resourceRows = rect{l.resources.x + 1, m.bodyY + l.toolbarHeight + 2, tableWidth, rowCount}
	selectorWidth := min(23, max(14, tableWidth/2))
	l.kindSelector = rect{l.resources.x + m.mainWidth - 2 - selectorWidth, m.bodyY + 1 + l.toolbarHeight/2, selectorWidth, 1}
	l.kindOptions = rect{l.kindSelector.x, l.kindSelector.y + 1, selectorWidth, len(resourceKinds) + 2}
	m.columns = resourceColumns(tableWidth)

	buttonY := l.inspector.y + 2 + l.selectionHeight
	x := l.inspector.x + 2
	for i, w := range []int{10, 8, 12} {
		l.buttons[i] = rect{x, buttonY, w, l.buttonHeight}
		x += w + 1
	}
	l.container = rect{l.inspector.x + 2, buttonY + l.buttonHeight, max(1, m.mainWidth-4), 1}
	l.detail = rect{l.inspector.x + 2, l.container.y + 1, max(1, m.mainWidth-6), max(1, l.inspector.y+l.inspector.h-1-(l.container.y+1))}
	m.inspector.Width, m.inspector.Height = l.detail.w, l.detail.h
	m.layout = l
	m.syncTable()
	if m.evidenceMenu {
		m.moveEvidence(0)
	}
	if m.drawerOpen {
		profile := lipgloss.ColorProfile()
		if !m.markdownReady || m.markdownWidth != m.conversation.Width || m.markdownProfile != profile {
			if renderer, err := newMarkdownRenderer(m.conversation.Width); err == nil {
				m.markdown = renderer
				m.markdownWidth = m.conversation.Width
				m.markdownProfile = profile
				m.markdownReady = true
			}
		}
		if m.conversationDirty || m.conversationWidth != m.conversation.Width || m.conversationProfile != profile {
			m.renderConversation(false)
		}
	}
	if !m.inspectorWrapped || m.inspectorWrapWidth != m.inspector.Width {
		m.inspector.SetContent(ansi.Hardwrap(m.detailText, m.inspector.Width, true))
		m.inspectorWrapWidth = m.inspector.Width
		m.inspectorWrapped = true
	}
}
