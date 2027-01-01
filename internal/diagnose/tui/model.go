package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
	"github.com/Jamels/netwatch/internal/diagnose/reports"
	"github.com/Jamels/netwatch/internal/diagnose/storage"
)

type screen string

const (
	menu        screen = "Main menu"
	target      screen = "Target"
	scope       screen = "Scope"
	running     screen = "Progress"
	result      screen = "Result"
	evidence    screen = "Evidence"
	export      screen = "Export report"
	list        screen = "Saved reports"
	compare     screen = "Compare recordings"
	comparison  screen = "Comparison"
	settings    screen = "Settings"
	pickSetting screen = "Setting"
	edit        screen = "Edit"
	rename      screen = "Rename recording"
	del         screen = "Delete recording"
	failure     screen = "Error"
	help        screen = "Help"
	busy        screen = "Working"
)

const (
	enter     = "enter"
	escape    = "esc"
	up        = "up"
	down      = "down"
	zero      = "0"
	quit      = "q"
	interrupt = "ctrl+c"
	question  = "?"
)

const (
	surveyModule = iota
	traceModule
	diagnoseModule
	certModule
	profileModule
	savedModule
	settingsModule
	exitModule
)

type menuItem struct {
	label string
	mode  string
	hint  string
}

var modules = []menuItem{
	{label: "Network survey", mode: diagnostics.SurveyMode, hint: "Check protocols and restrictions"},
	{label: "Trace connection", mode: "Trace connection", hint: "Step through DNS, TCP, TLS and HTTP"},
	{label: "Diagnose network", mode: "Diagnose network", hint: "Check local network plus a target"},
	{label: "Inspect certificate", mode: "Inspect certificates", hint: "Check TLS chain, trust and expiry"},
	{label: "Test profile", mode: "Test application", hint: "Run an application endpoint profile"},
	{label: "Saved reports", hint: "Inspect, compare and export runs"},
	{label: "Settings", hint: "Default target, privacy and theme"},
	{label: "Exit"},
}

var settingNames = []string{"Default target", "Stage timeout", "Local storage", "Theme", "Retention"}

type noticeKind int

const (
	noticeWarn noticeKind = iota
	noticeInfo
	noticeSuccess
)

type Options struct {
	Demo, ASCII, NoColor bool
	Theme                string
}

type model struct {
	store                                             *storage.Store
	cfg                                               storage.Settings
	opts                                              Options
	demoSessions                                      map[string]diagnostics.Session
	page, previous, targetBack, scopeBack, exportBack screen
	mode                                              string
	input                                             textinput.Model
	plan                                              diagnostics.Plan
	pendingSurvey                                     diagnostics.Plan
	lastPlan                                          diagnostics.Plan
	lastPlanID                                        string
	repeatTimeout                                     time.Duration
	repeatBackRow                                     int
	fromSaved                                         bool
	namingNetwork                                     bool
	repeatSurvey                                      *diagnostics.SurveyCheck
	row, scroll, selected, setting, evidenceIndex     int
	width, height                                     int
	dark                                              bool
	session                                           diagnostics.Session
	diff                                              reports.Comparison
	rows                                              []storage.Row
	base, baseLabel                                   string
	runs                                              <-chan update
	cancel                                            context.CancelFunc
	quitting                                          bool
	active                                            diagnostics.Probe
	notice                                            string
	noticeLevel                                       noticeKind
	busyText                                          string
	err, errHint                                      string
	retry                                             func() tea.Cmd
}

type update struct {
	event   *diagnostics.Event
	session diagnostics.Session
	err     error
}
type loaded struct {
	rows []storage.Row
	err  error
}
type opened struct {
	record diagnostics.Session
	other  *diagnostics.Session
	err    error
}
type done struct {
	next   screen
	notice string
	kind   noticeKind
	err    error
	hint   string
}
type profileLoaded struct {
	plan diagnostics.Plan
	err  error
}

type hintedError struct {
	msg  string
	hint string
}

func (e hintedError) Error() string { return e.msg }

func displayMode(mode string) string {
	switch mode {
	case diagnostics.SurveyMode:
		return "Network survey"
	case "Inspect certificates":
		return "Inspect certificate"
	case "Test application":
		return "Test profile"
	default:
		return mode
	}
}

func displaySessionLabel(label string) string {
	switch label {
	case diagnostics.SurveyMode, "Inspect certificates", "Test application":
		return displayMode(label)
	default:
		return label
	}
}

func rowTitle(r storage.Row) string {
	title := displaySessionLabel(r.Label)
	if r.FriendlyNetwork != "" {
		return r.FriendlyNetwork + " · " + title
	}
	return title
}

func Run(store *storage.Store, cfg storage.Settings, opts Options) error {
	// quic-go logs socket buffer tuning warnings to stderr, outside the alternate-screen renderer.
	if err := os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true"); err != nil {
		return err
	}
	m := newModel(store, cfg, opts)
	defer func() {
		if m.cancel != nil {
			m.cancel()
		}
	}()
	_, err := tea.NewProgram(m, tea.WithOutput(terminalOutput(os.Stdout))).Run()
	return err
}

func newModel(store *storage.Store, cfg storage.Settings, opts Options) *model {
	m := &model{store: store, cfg: cfg, opts: opts, page: menu, width: 80, height: 24, dark: true}
	if opts.Demo {
		m.demoSessions = map[string]diagnostics.Session{}
		for i := 0; i < 5; i++ {
			s := diagnostics.Demo(i)
			m.demoSessions[s.ID] = s
		}
		s := diagnostics.DemoSurvey(diagnostics.DemoSurveyPlan())
		m.demoSessions[s.ID] = s
	}
	return m
}

func (m *model) Init() tea.Cmd {
	if m.themeName() == "auto" && !m.opts.NoColor {
		return tea.RequestBackgroundColor
	}
	return nil
}

func (m *model) goTo(p screen) {
	m.page, m.row, m.scroll, m.notice, m.noticeLevel = p, 0, 0, "", noticeWarn
}

func (m *model) setNotice(kind noticeKind, msg string) {
	m.noticeLevel, m.notice = kind, msg
}

func (m *model) form(p screen, value, placeholder string) tea.Cmd {
	m.goTo(p)
	m.input = textinput.New()
	m.input.Prompt = ""
	m.input.Placeholder = placeholder
	m.input.CharLimit = 2048
	m.input.SetVirtualCursor(false)
	m.input.SetWidth(m.inputWidth())
	m.input.SetValue(value)
	m.input.CursorEnd()
	m.input.Focus()
	return nil
}

func (m *model) isEditing() bool { return m.page == target || m.page == edit || m.page == rename }

func (m *model) tooSmall() bool { return m.width < 48 || m.height < 16 }

func (m *model) inputWidth() int { return min(62, max(16, m.width-18)) }

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch x := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = x.Width, x.Height
		m.input.SetWidth(m.inputWidth())
	case tea.BackgroundColorMsg:
		m.dark = x.IsDark()
	case update:
		if m.page != running {
			break
		}
		if x.event != nil {
			if x.event.Completed {
				m.session.Probes = append(m.session.Probes, x.event.Probe)
				if m.active.Stage == x.event.Probe.Stage {
					m.active = diagnostics.Probe{}
				}
			} else {
				m.active = x.event.Probe
			}
			cmd = waitUpdate(m.runs)
		} else {
			m.cancel = nil
			if m.quitting {
				return m, tea.Quit
			}
			m.session = x.session
			m.goTo(result)
			if x.err != nil {
				m.setNotice(noticeWarn, "Recording failed; export is still available.")
			} else if !m.opts.Demo {
				m.setNotice(noticeSuccess, "Saved locally.")
			}
		}
	case loaded:
		if x.err != nil {
			m.showErrorWithHint("Could not load saved reports.", "Check file permissions on your NetWatch diagnostics data directory.", menu, func() tea.Cmd { return m.load(list) })
		} else {
			m.rows = x.rows
			m.goTo(list)
		}
	case opened:
		if x.err != nil {
			m.showErrorWithHint("Could not open recording.", "Return to Saved reports and try another recording.", list, nil)
		} else if x.other != nil {
			m.diff = reports.Compare(x.record, *x.other)
			m.goTo(comparison)
		} else {
			m.session = x.record
			m.savedResult()
		}
	case exportOpened:
		if x.err != nil {
			m.showErrorWithHint("Could not load recording for export.", "Return to Saved reports and try again.", list, nil)
		} else {
			m.session = x.record
			m.goTo(export)
		}
	case settingsSaved:
		if x.err != nil {
			m.showErrorWithHint("Could not save settings.", "Check write permissions on your NetWatch diagnostics data directory.", settings, nil)
		} else {
			m.cfg = x.cfg
			m.goTo(settings)
			m.setNotice(noticeSuccess, "Settings saved.")
		}
	case done:
		if x.err != nil {
			m.showErrorWithHint(x.err.Error(), x.hint, x.next, nil)
		} else if x.next == list {
			cmd = m.load(list)
		} else {
			m.goTo(x.next)
			m.setNotice(x.kind, x.notice)
		}
	case profileLoaded:
		if x.err != nil {
			m.page = target
			m.setNotice(noticeWarn, x.err.Error())
		} else {
			m.profileScope(x.plan)
		}
	case tea.KeyPressMsg:
		cmd = m.key(x)
	case tea.PasteMsg:
		if m.isEditing() && !m.tooSmall() {
			m.input, cmd = m.input.Update(tea.PasteMsg{Content: diagnostics.Clean(x.Content, 2048)})
		}
	}
	return m, cmd
}

func (m *model) key(k tea.KeyPressMsg) tea.Cmd {
	s := strings.ToLower(k.String())
	if s == interrupt {
		if m.cancel != nil {
			m.quitting = true
			m.cancel()
			return nil
		}
		return tea.Quit
	}
	if m.tooSmall() {
		switch s {
		case quit:
			if m.page != running {
				return tea.Quit
			}
		case zero:
			if m.isEditing() {
				return nil
			}
		case escape:
		default:
			return nil
		}
	}
	if m.isEditing() {
		switch s {
		case enter:
			return m.submit()
		case escape:
			return m.back()
		default:
			var cmd tea.Cmd
			m.input, cmd = m.input.Update(k)
			return cmd
		}
	}
	if m.page == running {
		if s == escape || s == zero || s == quit {
			if m.cancel != nil {
				m.cancel()
				m.setNotice(noticeWarn, "Canceling…")
			}
		}
		return nil
	}
	if m.page == busy {
		return nil
	}
	switch s {
	case zero:
		if m.page == menu {
			return tea.Quit
		}
		m.base, m.baseLabel = "", ""
		m.goTo(menu)
		return nil
	case quit:
		return tea.Quit
	case escape:
		return m.back()
	case question:
		if m.page != help {
			m.previous = m.page
			m.page = help
			m.scroll = 0
		}
		return nil
	}
	if s == up || s == down {
		d := 1
		if s == up {
			d = -1
		}
		if n := m.choices(); n > 0 {
			m.row = max(0, min(m.row+d, n-1))
		} else {
			m.scroll = max(0, m.scroll+d)
		}
		return nil
	}
	if (m.page == list || m.page == compare) && len(m.rows) > 0 {
		id := m.rows[m.row].ID
		switch s {
		case enter:
			if m.page == compare {
				if m.base == id {
					m.setNotice(noticeWarn, "Choose a different recording than the baseline.")
					return nil
				}
				return m.open(id, m.base)
			}
			return m.open(id, "")
		case "c":
			if m.page == list {
				if len(m.rows) < 2 {
					m.setNotice(noticeInfo, "Save at least two recordings to compare.")
					return nil
				}
				selected := m.row
				m.base = id
				m.baseLabel = rowTitle(m.rows[selected])
				m.goTo(compare)
				m.row = (selected + 1) % len(m.rows)
				return nil
			}
		case "e":
			if m.page == list {
				m.exportBack = list
				return m.openExport(id)
			}
		case "r":
			if m.page == list && !m.opts.Demo {
				m.selected = m.row
				m.namingNetwork = false
				return m.form(rename, m.rows[m.row].Label, "Report label")
			}
		case "n":
			if m.page == list && !m.opts.Demo {
				m.selected = m.row
				m.namingNetwork = true
				return m.form(rename, m.rows[m.row].FriendlyNetwork, "e.g. Office Wi-Fi")
			}
		case "d":
			if m.page == list && !m.opts.Demo {
				m.selected = m.row
				m.goTo(del)
			}
		}
		return nil
	}
	if m.page == comparison && s == "e" {
		m.exportBack = comparison
		m.goTo(export)
		return nil
	}
	if m.page == evidence && (s == "left" || s == "right") {
		d := 1
		if s == "left" {
			d = -1
		}
		m.evidenceIndex = max(0, min(m.evidenceIndex+d, len(m.session.Probes)-1))
		m.scroll = 0
		return nil
	}
	if m.page == result && s == "pgdown" {
		m.scroll++
		return nil
	}
	if m.page == result && s == "pgup" {
		m.scroll = max(0, m.scroll-1)
		return nil
	}
	if m.page == result && m.session.Mode == diagnostics.SurveyMode {
		switch s {
		case "e", "2":
			m.exportBack = result
			m.goTo(export)
		case "r", "3":
			return m.repeatSelectedSurvey()
		case enter, "1":
			if m.row < len(m.session.Probes) {
				m.evidenceIndex = m.row
				m.goTo(evidence)
			}
		}
		return nil
	}
	if m.page == scope {
		if s == enter {
			return m.start()
		}
		if s == "p" && m.mode == diagnostics.SurveyMode && m.pendingSurvey.Mode == "" && !m.fromSaved {
			m.targetBack = scope
			return m.form(target, "", "Path to survey.json (blank for default)")
		}
	}
	if m.page == failure && s == enter && m.retry != nil {
		return m.retry()
	}
	if s == enter && m.choices() > 0 {
		return m.choose(m.row)
	}
	if len(s) == 1 && s[0] >= '1' && s[0] <= '8' {
		i := int(s[0] - '1')
		if i < m.choices() {
			return m.choose(i)
		}
	}
	return nil
}

func (m *model) choices() int {
	switch m.page {
	case menu:
		return len(modules)
	case result:
		if m.session.Mode == diagnostics.SurveyMode {
			return len(m.session.Probes)
		}
		return 3
	case settings:
		return len(settingNames)
	case pickSetting:
		if m.setting == 2 {
			return 2
		}
		return 4
	case del:
		return 2
	case export:
		return 2
	case list:
		if len(m.rows) == 0 {
			return 2
		}
		return len(m.rows)
	case compare:
		return len(m.rows)
	}
	return 0
}

func (m *model) choose(i int) tea.Cmd {
	switch m.page {
	case menu:
		return m.module(i)
	case list:
		if len(m.rows) == 0 {
			if i == 0 {
				return m.module(surveyModule)
			}
			return m.module(traceModule)
		}
	case result:
		switch i {
		case 0:
			if len(m.session.Probes) > 0 {
				m.evidenceIndex = 0
				if m.mode == modules[certModule].mode {
					for j, p := range m.session.Probes {
						if p.Stage == "TLS" {
							m.evidenceIndex = j
							break
						}
					}
				}
				m.goTo(evidence)
			}
		case 1:
			m.exportBack = result
			m.goTo(export)
		case 2:
			if len(m.plan.Targets) > 0 {
				m.scopeBack = result
				m.goTo(scope)
			} else {
				return m.reenterRecording()
			}
		}
	case settings:
		m.setting = i
		switch i {
		case 2:
			m.goTo(pickSetting)
			if m.cfg.Raw {
				m.row = 1
			}
			return nil
		case 3:
			m.goTo(pickSetting)
			for idx, v := range []string{"grid", "light", "mono", "auto"} {
				if m.cfg.Theme == v {
					m.row = idx
					break
				}
			}
			return nil
		default:
			values := []string{m.cfg.Target, strconv.Itoa(m.cfg.Timeout), "", "", strconv.Itoa(m.cfg.Retention)}
			placeholders := []string{defaultDestination, "1-30", "", "", "0-3650"}
			return m.form(edit, values[i], placeholders[i])
		}
	case pickSetting:
		if m.setting == 2 {
			if i == 0 {
				return m.saveSetting("false")
			}
			return m.saveSetting("true")
		}
		themes := []string{"grid", "light", "mono", "auto"}
		if i >= 0 && i < len(themes) {
			return m.saveSetting(themes[i])
		}
	case del:
		if i == 0 {
			m.goTo(list)
			return nil
		}
		id := m.rows[m.selected].ID
		return m.operation(list, "Deleting recording…", "", noticeSuccess, func() error { return m.store.Delete(id) })
	case export:
		format := "markdown"
		if i == 1 {
			format = "json"
		}
		return m.exportReport(format)
	}
	return nil
}

const defaultDestination = "google.com"

func (m *model) liveDestination() string {
	if m.cfg.Target == "" {
		return defaultDestination
	}
	return m.cfg.Target
}

func (m *model) module(i int) tea.Cmd {
	m.mode = modules[i].mode
	m.base, m.baseLabel = "", ""
	m.repeatTimeout = 0
	m.repeatSurvey = nil
	m.pendingSurvey = diagnostics.Plan{}
	m.targetBack = menu
	switch i {
	case savedModule:
		return m.load(list)
	case settingsModule:
		m.goTo(settings)
	case exitModule:
		return tea.Quit
	case surveyModule:
		m.plan = diagnostics.Plan{}
		m.fromSaved = false
		if m.opts.Demo {
			m.plan = diagnostics.DemoSurveyPlan()
			m.scopeBack = menu
			m.goTo(scope)
			return nil
		}
		p, err := diagnostics.DefaultSurvey(m.cfg.Target, m.cfg.Timeout)
		if err != nil {
			cmd := m.form(target, "", "Path to survey.json")
			m.setNotice(noticeWarn, err.Error())
			return cmd
		}
		m.plan = p
		m.scopeBack = menu
		m.goTo(scope)
	case profileModule:
		m.plan = diagnostics.Plan{}
		return m.form(target, "", "Path to profile.json")
	default:
		m.plan = diagnostics.Plan{}
		value := m.liveDestination()
		if m.opts.Demo {
			value = "service.example"
		}
		return m.form(target, value, "example.com or https://example.com/")
	}
	return nil
}

func (m *model) reenterRecording() tea.Cmd {
	m.repeatTimeout = time.Duration(m.session.TimeoutSeconds) * time.Second
	m.targetBack = result
	if m.mode == modules[profileModule].mode {
		m.form(target, "", "Path to original profile.json")
		m.setNotice(noticeInfo, "Original profile paths are not stored; enter the path to confirm scope.")
	} else {
		m.form(target, "", "Original hostname or URL")
		m.setNotice(noticeInfo, "Original destinations are not stored; enter the target to confirm scope.")
	}
	return nil
}

func (m *model) submit() tea.Cmd {
	value := strings.TrimSpace(m.input.Value())
	switch m.page {
	case target:
		if m.mode == diagnostics.SurveyMode {
			if value == "" {
				if m.opts.Demo {
					m.profileScope(diagnostics.DemoSurveyPlan())
					return nil
				}
				p, err := diagnostics.DefaultSurvey(m.cfg.Target, m.cfg.Timeout)
				if err != nil {
					m.setNotice(noticeWarn, err.Error())
				} else {
					m.profileScope(p)
				}
				return nil
			}
			m.busyText = "Loading survey profile…"
			m.goTo(busy)
			return func() tea.Msg { p, err := diagnostics.LoadSurveyProfile(value); return profileLoaded{p, err} }
		}
		if m.mode == modules[profileModule].mode && !m.opts.Demo {
			if value == "" {
				m.setNotice(noticeWarn, "Enter a path to a v1 profile JSON file.")
				return nil
			}
			m.busyText = "Loading application profile…"
			m.goTo(busy)
			return func() tea.Msg { p, err := diagnostics.LoadProfile(value); return profileLoaded{p, err} }
		}
		if m.mode == modules[profileModule].mode {
			value = "service.example"
		}
		t, err := diagnostics.ParseTarget(value)
		if err != nil {
			m.setNotice(noticeWarn, err.Error())
			return nil
		}
		if m.mode == modules[certModule].mode && t.URL.Scheme != "https" {
			m.setNotice(noticeWarn, "Certificate inspection requires an HTTPS URL or hostname.")
			return nil
		}
		timeout := m.repeatTimeout
		if timeout <= 0 {
			timeout = time.Duration(m.cfg.Timeout) * time.Second
		}
		m.plan = diagnostics.Plan{Mode: m.mode, Targets: []diagnostics.Target{t}, Timeout: timeout, Local: m.mode == modules[diagnoseModule].mode}
		m.scopeBack = target
		m.targetBack = menu
		m.goTo(scope)
	case rename:
		id := m.rows[m.selected].ID
		if m.namingNetwork {
			return m.operation(list, "Saving network name…", "", noticeSuccess, func() error { return m.store.NameNetwork(id, value) })
		}
		if value == "" {
			m.setNotice(noticeWarn, "Enter a report label.")
			return nil
		}
		return m.operation(list, "Renaming report…", "", noticeSuccess, func() error { return m.store.Rename(id, value) })
	case edit:
		return m.saveSetting(value)
	}
	return nil
}

func (m *model) profileScope(plan diagnostics.Plan) {
	if m.repeatSurvey != nil {
		recovered, ok := matchSurveyRepeat(plan, *m.repeatSurvey, m.session, m.store.Secret)
		if !ok {
			m.goTo(target)
			m.setNotice(noticeWarn, "Use the original survey profile and destinations to repeat this test.")
			return
		}
		recovered.Timeout = time.Duration(m.session.TimeoutSeconds) * time.Second
		m.scheduleSurveyRepeat(recovered, target)
		return
	}
	m.pendingSurvey = diagnostics.Plan{}
	m.plan = plan
	m.scopeBack = target
	m.targetBack = menu
	m.goTo(scope)
}

func matchSurveyRepeat(plan diagnostics.Plan, selected diagnostics.SurveyCheck, session diagnostics.Session, secret []byte) (diagnostics.Plan, bool) {
	matches := func(p diagnostics.Plan) bool {
		key := diagnostics.NewSession("", p, secret).ComparableKey
		return key != "" && key == session.ComparableKey
	}
	for _, check := range plan.Survey {
		if check == selected && matches(plan) {
			return selectedSurvey(plan, check), true
		}
	}
	if len(session.SurveyChecks) == 1 {
		for _, check := range plan.Survey {
			if check.Test == selected.Test {
				candidate := selectedSurvey(plan, check)
				if matches(candidate) {
					return candidate, true
				}
			}
		}
	}
	return diagnostics.Plan{}, false
}

func selectedSurvey(plan diagnostics.Plan, check diagnostics.SurveyCheck) diagnostics.Plan {
	plan.Targets = []diagnostics.Target{plan.Targets[check.Endpoint-1]}
	plan.Survey = []diagnostics.SurveyCheck{{Endpoint: 1, Test: check.Test}}
	return plan
}

func (m *model) repeatSelectedSurvey() tea.Cmd {
	if m.row >= len(m.session.Probes) {
		return nil
	}
	p := m.session.Probes[m.row]
	check := diagnostics.SurveyCheck{Endpoint: p.Endpoint, Test: p.Stage}
	if len(m.plan.Targets) >= check.Endpoint && check.Endpoint > 0 {
		m.scheduleSurveyRepeat(selectedSurvey(m.plan, check), result)
		return nil
	}
	m.repeatSurvey = &check
	m.targetBack = result
	cmd := m.form(target, "", "Path to original survey.json (blank for default)")
	m.setNotice(noticeInfo, "Original profiles are not stored; reopen the profile to confirm scope.")
	return cmd
}

func (m *model) scheduleSurveyRepeat(plan diagnostics.Plan, back screen) {
	m.repeatSurvey = nil
	m.pendingSurvey = plan
	m.scopeBack = back
	m.repeatBackRow = m.row
	m.goTo(scope)
}

func (m *model) back() tea.Cmd {
	switch m.page {
	case menu:
		return nil
	case settings, list:
		m.goTo(menu)
	case target:
		if m.targetBack != "" {
			if m.targetBack == result {
				m.repeatSurvey = nil
			}
			m.goTo(m.targetBack)
			m.targetBack = menu
			return nil
		}
		m.goTo(menu)
	case help:
		m.page = m.previous
		m.scroll = 0
	case failure:
		m.goTo(m.previous)
	case scope:
		repeat := m.pendingSurvey.Mode == diagnostics.SurveyMode
		m.pendingSurvey = diagnostics.Plan{}
		back := m.scopeBack
		if back == "" {
			back = menu
		}
		m.goTo(back)
		if repeat && m.page == result {
			m.row = m.repeatBackRow
		}
	case edit, pickSetting:
		m.goTo(settings)
	case rename, del:
		m.goTo(list)
	case compare:
		m.base, m.baseLabel = "", ""
		m.goTo(list)
	case evidence:
		m.goTo(result)
		if m.session.Mode == diagnostics.SurveyMode {
			m.row = m.evidenceIndex
		}
	case export:
		m.goTo(m.exportBack)
	case comparison:
		m.base, m.baseLabel = "", ""
		if len(m.rows) > 0 {
			m.goTo(list)
			return nil
		}
		return m.load(list)
	case result:
		if m.fromSaved {
			return m.load(list)
		}
		m.goTo(menu)
	default:
		m.goTo(menu)
	}
	return nil
}

func (m *model) load(p screen) tea.Cmd {
	m.busyText = "Loading saved reports…"
	m.goTo(busy)
	return func() tea.Msg {
		if !m.opts.Demo {
			rows, err := m.store.List()
			return loaded{rows, err}
		}
		rows := []storage.Row{}
		for i := 0; i < 5; i++ {
			s := diagnostics.Demo(i)
			rows = append(rows, storage.Row{ID: s.ID, Label: s.Label, Date: s.Started.Format("2006-01-02"), Partial: s.Partial})
		}
		return loaded{rows, nil}
	}
}

func (m *model) open(id, other string) tea.Cmd {
	m.busyText = "Opening report…"
	if other != "" {
		m.busyText = "Comparing reports…"
	}
	m.goTo(busy)
	return func() tea.Msg {
		r, err := m.get(id)
		if err != nil || other == "" {
			return opened{record: r, err: err}
		}
		a, err := m.get(other)
		return opened{a, &r, err}
	}
}

type exportOpened opened

func (m *model) openExport(id string) tea.Cmd {
	m.busyText = "Preparing export…"
	m.goTo(busy)
	return func() tea.Msg { r, err := m.get(id); return exportOpened{record: r, err: err} }
}

func (m *model) get(id string) (diagnostics.Session, error) {
	if m.opts.Demo {
		return m.demoSessions[id], nil
	}
	return m.store.Get(id)
}

func (m *model) savedResult() {
	m.mode = m.session.Mode
	m.plan = diagnostics.Plan{}
	m.pendingSurvey = diagnostics.Plan{}
	m.repeatSurvey = nil
	if m.session.ID != "" && m.session.ID == m.lastPlanID {
		m.plan = m.lastPlan
	} else if m.session.Demo && m.session.Mode == diagnostics.SurveyMode {
		m.plan = diagnostics.DemoSurveyPlan()
	}
	m.fromSaved = true
	m.goTo(result)
}

func (m *model) operation(next screen, busyMsg, notice string, kind noticeKind, f func() error) tea.Cmd {
	m.busyText = busyMsg
	m.goTo(busy)
	return func() tea.Msg {
		err := f()
		var hint string
		var he hintedError
		if errors.As(err, &he) {
			hint = he.hint
		} else if err != nil {
			err = errors.New("Operation failed; check local permissions and available disk space.")
		}
		return done{next, notice, kind, err, hint}
	}
}

func (m *model) exportPath(format string) string {
	stem := "tracr-" + m.session.ID
	if m.exportBack == comparison {
		stem = "tracr-compare-" + m.diff.Baseline + "-" + m.diff.Comparison
	}
	ext := ".md"
	if format == "json" {
		ext = ".json"
	}
	return filepath.Base(stem) + ext
}

func (m *model) exportReport(format string) tea.Cmd {
	r, c, isComparison := m.session, m.diff, m.exportBack == comparison
	path := m.exportPath(format)
	return m.operation(m.exportBack, "Exporting "+path+"…", "Exported "+path+" to the current directory.", noticeSuccess, func() error {
		err := storage.WriteNew(path, func(w io.Writer) error {
			if isComparison {
				return reports.WriteComparison(w, c, format)
			}
			return reports.Write(w, r, format, false)
		})
		if errors.Is(err, os.ErrExist) {
			if isComparison {
				return hintedError{
					msg:  path + " already exists — nothing was overwritten.",
					hint: fmt.Sprintf("Move the existing file, or run: netwatch diagnose compare %s %s --format %s --output new-report.%s", c.Baseline, c.Comparison, format, map[string]string{"markdown": "md", "json": "json"}[format]),
				}
			}
			return hintedError{
				msg:  path + " already exists — nothing was overwritten.",
				hint: fmt.Sprintf("Move the existing file, or run: netwatch diagnose export %s --format %s --output new-report.%s", r.ID, format, map[string]string{"markdown": "md", "json": "json"}[format]),
			}
		}
		return err
	})
}

func (m *model) showErrorWithHint(message, hint string, back screen, retry func() tea.Cmd) {
	m.goTo(failure)
	m.err, m.errHint, m.previous, m.retry = message, hint, back, retry
}

func (m *model) saveSetting(value string) tea.Cmd {
	cfg := m.cfg
	n, numErr := strconv.Atoi(value)
	var validationErr string
	switch m.setting {
	case 0:
		if value != "" {
			if _, err := diagnostics.ParseTarget(value); err != nil {
				validationErr = "Enter a valid HTTP(S) URL or hostname without credentials, query or fragment."
			}
		}
		cfg.Target = value
	case 1:
		if numErr != nil || n < 1 || n > 30 {
			validationErr = "Enter a whole number of seconds between 1 and 30."
		}
		cfg.Timeout = n
	case 2:
		if value != "true" && value != "false" {
			validationErr = "Select Redacted or Keep raw metadata."
		}
		cfg.Raw = value == "true"
	case 3:
		if value != "grid" && value != "light" && value != "mono" && value != "auto" {
			validationErr = "Select grid, light, mono or auto."
		}
		cfg.Theme = value
	case 4:
		if numErr != nil || n < 0 || n > 3650 {
			validationErr = "Enter days between 0 and 3650 (0 disables automatic deletion)."
		}
		cfg.Retention = n
	}
	if validationErr != "" {
		m.setNotice(noticeWarn, validationErr)
		return nil
	}
	if m.opts.Demo {
		m.cfg = cfg
		m.goTo(settings)
		m.setNotice(noticeSuccess, "Updated for this demo session.")
		return nil
	}
	m.busyText = "Saving settings…"
	m.goTo(busy)
	return func() tea.Msg { return settingsSaved{cfg, m.store.SetSettings(cfg)} }
}

type settingsSaved struct {
	cfg storage.Settings
	err error
}

func waitUpdate(ch <-chan update) tea.Cmd {
	return func() tea.Msg { return <-ch }
}

func (m *model) start() tea.Cmd {
	m.fromSaved = false
	if m.pendingSurvey.Mode == diagnostics.SurveyMode {
		m.plan, m.pendingSurvey = m.pendingSurvey, diagnostics.Plan{}
	}
	plan := m.plan
	cfg := m.cfg
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.goTo(running)
	m.active = diagnostics.Probe{}
	if m.opts.Demo {
		s := diagnostics.Demo(0)
		if m.mode == modules[certModule].mode {
			s = diagnostics.Demo(3)
		} else if m.mode == diagnostics.SurveyMode {
			s = diagnostics.DemoSurvey(plan)
		}
		s.Mode = m.mode
		m.session = s
		m.goTo(result)
		cancel()
		m.cancel = nil
		return nil
	}
	s := diagnostics.NewSession(storage.ID(), plan, m.store.Secret)
	m.lastPlanID, m.lastPlan = s.ID, plan
	m.session = s
	ch := make(chan update, 128)
	m.runs = ch
	go func() {
		defer cancel()
		saveErr := m.store.Save(s, cfg.Raw)
		final := (diagnostics.Engine{}).Run(ctx, plan, s, func(e diagnostics.Event) {
			select {
			case ch <- update{event: &e}:
			case <-ctx.Done():
			}
		}, func(s diagnostics.Session) {
			if err := m.store.Save(s, cfg.Raw); err != nil {
				saveErr = err
			}
		})
		ch <- update{session: final, err: saveErr}
	}()
	return waitUpdate(ch)
}

func (m *model) fieldDescription() string {
	d := []string{
		"Default hostname or URL used by single-target modes and the default survey. Leave blank for " + defaultDestination + ".",
		"Maximum wait time per stage, from 1 to 30 seconds.",
		"",
		"",
		"Days to keep local recordings (0-3650). Set to 0 to disable automatic cleanup.",
	}
	return d[m.setting]
}

func (m *model) title() string {
	switch m.page {
	case rename:
		if m.namingNetwork {
			return "TRACR / Name network"
		}
		return "TRACR / Rename report"
	case menu:
		return "TRACR"
	case target, scope, running, result:
		return "TRACR / " + displayMode(m.mode)
	case evidence:
		return fmt.Sprintf("TRACR / Evidence / %s", m.session.Probes[m.evidenceIndex].Stage)
	case edit, pickSetting:
		return "TRACR / Settings / " + settingNames[m.setting]
	case compare:
		return "TRACR / Compare reports"
	}
	return "TRACR / " + string(m.page)
}
