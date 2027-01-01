package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/Jamels/netwatch/internal/diagnose/storage"
)

func TestCompactScopeCannotAuthorizeProbe(t *testing.T) {
	for _, size := range [][2]int{{47, 24}, {80, 15}} {
		m := newModel(nil, storage.Defaults(), Options{Demo: true})
		press(m, '3')
		m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
		if m.page != scope {
			t.Fatalf("setup did not reach scope: %s", m.page)
		}
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		if !strings.Contains(m.View().Content, "Resize") {
			t.Fatalf("fallback not visible at %v", size)
		}
		_, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
		if m.page != scope || m.cancel != nil || cmd != nil {
			t.Fatalf("hidden scope accepted confirmation at %v; screen is %s", size, m.page)
		}
		m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
		if m.page != target {
			t.Fatalf("Escape did not return to target at %v", size)
		}
	}
}

func TestCompactZeroNavigatesWithoutStartingProbe(t *testing.T) {
	m := newModel(nil, storage.Defaults(), Options{Demo: true})
	m.goTo(result)
	m.Update(tea.WindowSizeMsg{Width: 47, Height: 24})

	zeroKey := tea.KeyPressMsg{Code: '0', Text: "0"}
	_, cmd := m.Update(zeroKey)
	if m.page != menu || cmd != nil || m.cancel != nil {
		t.Fatalf("0 on the hidden result should return to the menu, got %s", m.page)
	}
	_, cmd = m.Update(zeroKey)
	if cmd == nil {
		t.Fatal("0 on the hidden menu did not issue a quit command")
	}
	if msg := cmd(); msg != tea.Quit() {
		t.Fatalf("0 on the hidden menu sent %T instead of a quit message", msg)
	}
}

func TestCompactZeroPreservesFocusedDraft(t *testing.T) {
	for _, page := range []screen{target, edit, rename} {
		t.Run(string(page), func(t *testing.T) {
			m := newModel(nil, storage.Defaults(), Options{Demo: true})
			m.form(page, "draft", "")
			m.Update(tea.WindowSizeMsg{Width: 47, Height: 24})

			_, cmd := m.Update(tea.KeyPressMsg{Code: '0', Text: "0"})
			if m.page != page || m.input.Value() != "draft" || cmd != nil {
				t.Fatalf("hidden 0 must leave the editor and draft unchanged; screen=%s draft=%q", m.page, m.input.Value())
			}
		})
	}
}
