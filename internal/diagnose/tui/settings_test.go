package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/Jamels/netwatch/internal/diagnose/storage"
)

func TestSettingsOverviewShowsCurrentValues(t *testing.T) {
	cfg := storage.Settings{Target: "service.example", Timeout: 11, Raw: true, Theme: "light", Retention: 42}
	m := newModel(nil, cfg, Options{NoColor: true})
	press(m, '7')
	frame := m.View().Content
	for _, expected := range []string{"service.example", "11 s", "Keep raw metadata", "Light", "42 days"} {
		if !strings.Contains(frame, expected) {
			t.Errorf("Settings overview missing %q:\n%s", expected, frame)
		}
	}
}

func TestSettingsOverviewShowsBuiltInDestination(t *testing.T) {
	m := newModel(nil, storage.Defaults(), Options{NoColor: true})
	press(m, '7')
	if !strings.Contains(m.View().Content, "google.com (default)") {
		t.Fatal("Settings did not show the built-in destination")
	}
}

func TestSettingsPickersSaveWithoutTyping(t *testing.T) {
	store, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	m := newModel(store, storage.Defaults(), Options{NoColor: true})
	press(m, '7')

	// Local storage picker (setting 3)
	press(m, '3')
	if m.page != pickSetting || m.row != 0 {
		t.Fatalf("expected Local storage picker at row 0, got %s row %d", m.page, m.row)
	}
	_, cmd := m.Update(tea.KeyPressMsg{Code: '2', Text: "2"})
	if cmd == nil {
		t.Fatal("expected save command from picker")
	}
	m.Update(cmd())
	if m.page != settings || !m.cfg.Raw {
		t.Fatalf("expected settings with Raw=true, got %s Raw=%v", m.page, m.cfg.Raw)
	}

	// Theme picker (setting 4)
	press(m, '4')
	if m.page != pickSetting || m.row != 0 {
		t.Fatalf("expected Theme picker at row 0, got %s row %d", m.page, m.row)
	}
	_, cmd = m.Update(tea.KeyPressMsg{Code: '2', Text: "2"})
	if cmd == nil {
		t.Fatal("expected save command from theme picker")
	}
	m.Update(cmd())
	if m.page != settings || m.cfg.Theme != "light" {
		t.Fatalf("expected settings with Theme=light, got %s Theme=%q", m.page, m.cfg.Theme)
	}
}
