package tui

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
	"github.com/Jamels/netwatch/internal/diagnose/storage"
	"github.com/charmbracelet/x/ansi"
	teatest "github.com/charmbracelet/x/exp/teatest/v2"
)

func press(m *model, r rune) { m.Update(tea.KeyPressMsg{Code: r, Text: string(r)}) }

func TestLiveTargetPrefillRequiresScopeConfirmation(t *testing.T) {
	for _, key := range []rune{'2', '3', '4'} {
		for _, tc := range []struct{ saved, want string }{
			{"", "google.com"},
			{"https://service.example/ready", "https://service.example/ready"},
		} {
			cfg := storage.Defaults()
			cfg.Target = tc.saved
			m := newModel(nil, cfg, Options{})
			press(m, key)
			if m.page != target || m.input.Value() != tc.want {
				t.Fatalf("mode %c with saved value %q: got %s with %q, want target with %q", key, tc.saved, m.page, m.input.Value(), tc.want)
			}
			_, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
			if m.page != scope || len(m.plan.Targets) != 1 || cmd != nil || m.cancel != nil {
				t.Fatalf("mode %c must stop at scope without starting a probe; got %s", key, m.page)
			}
		}
	}
}

func TestGuidedDemoKeyboard(t *testing.T) {
	m := newModel(nil, storage.Defaults(), Options{Demo: true, NoColor: true})
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.page != target || m.mode != "Trace connection" {
		t.Fatalf("%s %s", m.page, m.mode)
	}
	if !strings.Contains(m.View().Content, " ]") {
		t.Fatal("target field closing bracket was clipped")
	}
	m.input.SetValue("service")
	m.Update(tea.PasteMsg{Content: "20q.example"})
	press(m, '2')
	if m.page != target || m.input.Value() != "service20q.example2" {
		t.Fatalf("%s %q", m.page, m.input.Value())
	}
	m.Update(tea.WindowSizeMsg{Width: 57, Height: 16})
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.page != scope || len(m.plan.Targets) != 1 {
		t.Fatalf("%s %+v", m.page, m.plan)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.page != result || !m.session.Demo {
		t.Fatalf("%s %+v", m.page, m.session)
	}
	press(m, '1')
	if m.page != evidence {
		t.Fatal(m.page)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	if m.evidenceIndex != 1 {
		t.Fatal(m.evidenceIndex)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.page != result {
		t.Fatal(m.page)
	}
	press(m, '0')
	if m.page != menu {
		t.Fatal(m.page)
	}
}

func TestRepeatSavedRecordingKeepsMode(t *testing.T) {
	for _, mode := range []string{"Diagnose network", "Inspect certificates", "Test application"} {
		t.Run(mode, func(t *testing.T) {
			m := newModel(nil, storage.Defaults(), Options{})
			m.session = diagnostics.Session{Mode: mode, TimeoutSeconds: 11, Targets: []string{"Endpoint 01"}}
			m.savedResult()
			press(m, '3')
			if m.page != target || m.mode != mode {
				t.Fatalf("repeat opened %s in %s; want %s", m.page, m.mode, mode)
			}
			if m.input.Value() != "" {
				t.Fatalf("a redacted target must be entered explicitly: %q", m.input.Value())
			}
			if mode != "Test application" {
				m.input.SetValue("https://service.example/path")
				m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
				if m.page != scope || m.plan.Timeout != 11*time.Second || m.plan.Local != (mode == "Diagnose network") {
					t.Fatalf("wrong repeat plan in %s: %+v", m.page, m.plan)
				}
			}
		})
	}
}

func TestRepeatReopenedRecordingUsesInMemoryPlan(t *testing.T) {
	m := newModel(nil, storage.Defaults(), Options{})
	endpoint, err := diagnostics.ParseTarget("https://service.example/ready")
	if err != nil {
		t.Fatal(err)
	}
	endpoint.Expected = 204
	m.lastPlanID = "original"
	m.lastPlan = diagnostics.Plan{Mode: "Test application", Targets: []diagnostics.Target{endpoint}, Timeout: 11 * time.Second}
	m.session = diagnostics.Session{ID: m.lastPlanID, Mode: m.lastPlan.Mode, Targets: []string{"Endpoint 01"}}
	m.savedResult()
	press(m, '3')
	if m.page != scope || len(m.plan.Targets) != 1 || m.plan.Targets[0] != endpoint || m.plan.Timeout != 11*time.Second {
		t.Fatalf("repeat lost the in-memory plan: %+v", m.plan)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.page != result {
		t.Fatalf("scope Escape returned to %s", m.page)
	}
}

func TestRepeatSavedSingleSurveyCheckFromOriginalProfile(t *testing.T) {
	store, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	plan, err := diagnostics.DefaultSurvey("https://service.example/health", 7)
	if err != nil {
		t.Fatal(err)
	}
	check := diagnostics.SurveyCheck{Endpoint: 2, Test: "https"}
	run := selectedSurvey(plan, check)
	s := diagnostics.NewSession("repeat", run, store.Secret)
	s.Probes = []diagnostics.Probe{{Endpoint: 1, Stage: check.Test, Outcome: diagnostics.Available}}
	if err := store.Save(s, false); err != nil {
		t.Fatal(err)
	}
	m := newModel(store, storage.Defaults(), Options{})
	m.session, err = store.Get(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	m.savedResult()
	press(m, 'r')
	if m.page != target {
		t.Fatalf("reopened redacted recording must ask for the profile, got %s", m.page)
	}
	m.profileScope(plan)
	got := m.pendingSurvey
	if m.page != scope || len(got.Survey) != 1 || got.Survey[0].Test != check.Test ||
		len(got.Targets) != 1 || got.Targets[0].URL.String() != run.Targets[0].URL.String() || got.Timeout != 7*time.Second {
		t.Fatalf("original profile did not recover the saved test: screen %s, notice %q", m.page, m.notice)
	}
}

func TestMenuRenderAndResize(t *testing.T) {
	m := newModel(nil, storage.Defaults(), Options{Demo: true, NoColor: true, ASCII: true})
	v := m.View()
	if !v.AltScreen || strings.Contains(v.Content, "\x1b") {
		t.Fatal(v)
	}
	golden := filepath.Join("testdata", "menu.txt")
	got := []byte(v.Content + "\n")
	if os.Getenv("TRACR_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, got, 0600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("menu rendering changed:\n%s", got)
	}
	m.session = diagnostics.Demo(0)
	m.session.Probes[0].Detail = strings.Repeat("東京e\u0301🙂 ", 40) + "\x1b[2J"
	m.goTo(evidence)
	for _, size := range [][2]int{{80, 24}, {100, 30}, {120, 40}, {160, 50}, {45, 13}} {
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		v := m.View()
		lines := strings.Split(v.Content, "\n")
		if len(lines) > size[1] || strings.Contains(v.Content, "\x1b") {
			t.Fatalf("bad frame at %v", size)
		}
		for _, line := range lines {
			if ansi.StringWidth(line) > size[0] {
				t.Fatalf("wrapped at %v: %q", size, line)
			}
		}
		if !strings.Contains(v.Content, "DEMO") || !strings.Contains(v.Content, "[Esc]") {
			t.Fatalf("missing state/hint: %s", v.Content)
		}
	}
}

func TestTeaNumberedMenu(t *testing.T) {
	tm := teatest.NewTestModel(t, newModel(nil, storage.Defaults(), Options{Demo: true, NoColor: true, ASCII: true}), teatest.WithInitialTermSize(80, 24))
	defer tm.Quit()
	teatest.WaitFor(t, tm.Output(), func(b []byte) bool { return bytes.Contains(b, []byte("Diagnose network")) }, teatest.WithDuration(2*time.Second))
	tm.Type("4")
	teatest.WaitFor(t, tm.Output(), func(b []byte) bool { return bytes.Contains(b, []byte("Target")) }, teatest.WithDuration(2*time.Second))
	tm.Send(tea.KeyPressMsg{Code: tea.KeyEscape})
	teatest.WaitFor(t, tm.Output(), func(b []byte) bool { return bytes.Contains(b, []byte("Diagnose network")) }, teatest.WithDuration(2*time.Second))
	tm.Type("0")
	tm.WaitFinished(t, teatest.WithFinalTimeout(2*time.Second))
}

func TestSurveyDemoScopeTableDetailAndRepeat(t *testing.T) {
	m := newModel(nil, storage.Defaults(), Options{Demo: true, NoColor: true, ASCII: true})
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 32})
	press(m, '1')
	if m.page != scope || m.plan.Mode != diagnostics.SurveyMode || m.cancel != nil || !strings.Contains(m.View().Content, "wss://service.example:443/socket") {
		t.Fatal("survey must open scope immediately showing destinations and tests without running")
	}
	press(m, 'p')
	if m.page != target {
		t.Fatalf("pressing p on survey scope should open profile path input, got %s", m.page)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.page != scope || len(m.plan.Survey) == 0 {
		t.Fatalf("canceling profile input must return to survey scope, got %s", m.page)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	frame := m.View().Content
	for _, want := range []string{"Can't determine", "Test", "Outcome", "Evidence", "Interpretation", "timed out", "explicitly denied"} {
		if !strings.Contains(frame, want) {
			t.Errorf("survey table missing %q", want)
		}
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.page != evidence || m.session.Probes[m.evidenceIndex].Stage != "https" {
		t.Fatal("did not open the selected row")
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	press(m, 'r')
	if m.page != scope || len(m.pendingSurvey.Survey) != 1 || m.pendingSurvey.Survey[0].Test != "https" {
		t.Fatal("repeat did not require confirmation for only the selected row")
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.page != result || m.row != 1 {
		t.Fatalf("canceling repeat returned to %s at row %d; want Result at row 1", m.page, m.row)
	}
	press(m, '3')
	if m.page != scope || len(m.pendingSurvey.Survey) != 1 || m.pendingSurvey.Survey[0].Test != "https" {
		t.Fatal("numbered repeat after cancel must still target HTTPS")
	}
}

func TestSurveyProgressUsesProfileTestCount(t *testing.T) {
	m := newModel(nil, storage.Defaults(), Options{NoColor: true})
	m.plan = diagnostics.DemoSurveyPlan()
	m.session = diagnostics.DemoSurvey(m.plan)
	m.goTo(running)
	if !strings.Contains(m.View().Content, "7 of 7") {
		t.Fatal("survey progress did not show the profile test count")
	}
}

func TestFailedTLSNegotiationEvidence(t *testing.T) {
	m := newModel(nil, storage.Defaults(), Options{NoColor: true})
	m.session.Probes = []diagnostics.Probe{{Stage: "TLS", Status: diagnostics.Fail, TLSVersion: "0x0000", Trust: "failed"}}
	m.goTo(evidence)
	frame := m.View().Content
	if strings.Contains(frame, "0x0000") || !strings.Contains(frame, "Protocol     unavailable / ALPN not negotiated") {
		t.Fatalf("missing unavailable TLS negotiation evidence:\n%s", frame)
	}
}

func TestSavedReportsInPlaceCompareFlow(t *testing.T) {
	m := newModel(nil, storage.Defaults(), Options{Demo: true, NoColor: true})
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	cmd := m.module(savedModule)
	if cmd == nil {
		t.Fatal("expected load command")
	}
	m.Update(cmd())
	if m.page != list || len(m.rows) != 5 {
		t.Fatalf("got %s with %d rows", m.page, len(m.rows))
	}
	press(m, 'c')
	if m.page != compare || m.base != "demo-01" || m.row != 1 {
		t.Fatalf("compare setup failed: page=%s base=%q row=%d", m.page, m.base, m.row)
	}
	_, cmd = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("expected open command for comparison")
	}
	m.Update(cmd())
	if m.page != comparison {
		t.Fatalf("expected comparison page, got %s", m.page)
	}
	frame := m.View().Content
	for _, want := range []string{"Connected", "Access denied", "4 comparable checks", "1 changed observation."} {
		if !strings.Contains(frame, want) {
			t.Errorf("comparison view missing %q:\n%s", want, frame)
		}
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.page != list || m.base != "" {
		t.Fatalf("Esc from comparison should return to Saved reports with cleared baseline, got %s (%q)", m.page, m.base)
	}
}

func TestCertificateAndDiagnoseResultViews(t *testing.T) {
	m := newModel(nil, storage.Defaults(), Options{Demo: true, NoColor: true})
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.mode = modules[certModule].mode
	m.session = diagnostics.Demo(3)
	m.session.Mode = modules[certModule].mode
	m.goTo(result)
	certFrame := m.View().Content
	for _, want := range []string{"Certificate", "Trust", "failed", "Demo issuing authority", "expired"} {
		if !strings.Contains(certFrame, want) {
			t.Errorf("cert result missing %q:\n%s", want, certFrame)
		}
	}

	m.mode = modules[diagnoseModule].mode
	m.session = diagnostics.Session{
		Mode:    modules[diagnoseModule].mode,
		Targets: []string{"https://service.example:443"},
		Probes: []diagnostics.Probe{
			{Endpoint: 0, Stage: "Interfaces", Status: diagnostics.Pass, Observation: "1 active interface (1 IPv4, 0 IPv6)"},
			{Endpoint: 0, Stage: "Proxy", Status: diagnostics.Pass, Observation: "No HTTP(S) environment proxy configured"},
			{Endpoint: 1, Stage: "DNS", Status: diagnostics.Pass, Observation: "Resolved"},
		},
	}
	m.goTo(result)
	diagFrame := m.View().Content
	for _, want := range []string{"Local network", "1 active interface", "Target check"} {
		if !strings.Contains(diagFrame, want) {
			t.Errorf("diagnose result missing %q:\n%s", want, diagFrame)
		}
	}
}

func TestFootersFit80ColsWithoutTruncation(t *testing.T) {
	rows := []storage.Row{
		{ID: "aaa111222333", Label: "Trace connection", Date: "2026-01-01"},
		{ID: "bbb111222333", Label: "Network survey", Date: "2026-01-02", Partial: true},
	}
	cases := []struct {
		name  string
		setup func(*model)
	}{
		{"menu", func(m *model) { m.goTo(menu) }},
		{"target", func(m *model) { m.module(traceModule) }},
		{"survey-scope", func(m *model) { m.module(surveyModule) }},
		{"survey-result", func(m *model) {
			m.plan = diagnostics.DemoSurveyPlan()
			m.session = diagnostics.DemoSurvey(m.plan)
			m.mode = diagnostics.SurveyMode
			m.goTo(result)
		}},
		{"trace-result", func(m *model) {
			m.session = diagnostics.Demo(1)
			m.mode = m.session.Mode
			m.goTo(result)
		}},
		{"evidence", func(m *model) {
			m.session = diagnostics.Demo(1)
			m.goTo(evidence)
		}},
		{"list-live", func(m *model) {
			m.opts.Demo = false
			m.rows = rows
			m.goTo(list)
		}},
		{"compare", func(m *model) {
			m.opts.Demo = false
			m.rows = rows
			m.base = rows[0].ID
			m.baseLabel = "Trace connection"
			m.goTo(compare)
		}},
		{"settings", func(m *model) { m.goTo(settings) }},
		{"export", func(m *model) {
			m.session = diagnostics.Demo(0)
			m.goTo(export)
		}},
		{"help", func(m *model) {
			m.previous = menu
			m.goTo(help)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newModel(nil, storage.Defaults(), Options{Demo: true, NoColor: true, ASCII: true})
			m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
			tc.setup(m)
			lines := strings.Split(m.View().Content, "\n")
			footer := strings.TrimSpace(lines[len(lines)-1])
			if strings.HasSuffix(footer, "...") {
				t.Fatalf("footer truncated at 80 cols for %s: %q", tc.name, footer)
			}
		})
	}
}

func TestNetworkLineOmitsUnavailableFields(t *testing.T) {
	s := diagnostics.Session{Network: &diagnostics.NetworkContext{Interface: "eth0"}}
	got := networkLine(s)
	if got != "Interface: eth0" || strings.Contains(got, "unavailable") || strings.Contains(got, "Gateway") {
		t.Fatalf("unexpected networkLine: %q", got)
	}
}
