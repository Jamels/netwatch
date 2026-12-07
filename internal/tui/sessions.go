package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/theme"
)

// SessionsBrowserModel lets users browse recorded SQLite sessions and pick one to replay.
type SessionsBrowserModel struct {
	th         *theme.Theme
	sessions   []network.Session
	cursor     int
	selectedID string
	width      int
	height     int
}

func NewSessionsBrowserModel(sessions []network.Session, th *theme.Theme, initW, initH int) *SessionsBrowserModel {
	if initW <= 0 {
		initW = 100
	}
	if initH <= 0 {
		initH = 30
	}
	return &SessionsBrowserModel{
		th:       th,
		sessions: sessions,
		width:    initW,
		height:   initH,
	}
}

func (m *SessionsBrowserModel) SelectedSessionID() string { return m.selectedID }

func (m *SessionsBrowserModel) Init() tea.Cmd { return nil }

func (m *SessionsBrowserModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil
	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "esc", "ctrl+c":
			m.selectedID = ""
			return m, tea.Quit
		case "up", "k":
			if len(m.sessions) > 0 {
				m.cursor = (m.cursor - 1 + len(m.sessions)) % len(m.sessions)
			}
			return m, nil
		case "down", "j":
			if len(m.sessions) > 0 {
				m.cursor = (m.cursor + 1) % len(m.sessions)
			}
			return m, nil
		case "enter", "space":
			if len(m.sessions) > 0 && m.cursor < len(m.sessions) {
				m.selectedID = m.sessions[m.cursor].ID
				return m, tea.Quit
			}
			return m, nil
		}
	}
	return m, nil
}

func (m *SessionsBrowserModel) View() tea.View {
	th := m.th
	w, h := m.width, m.height
	if w <= 0 || h <= 0 {
		return tea.NewView("")
	}
	if w < 64 || h < 18 {
		msg := fmt.Sprintf("NetWatch - Recorded Sessions\nTerminal too small (%dx%d).", w, h)
		return tea.NewView(ClampFrame(lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, th.Styles.ModalBox.Width(minInt(w-2, 42)).Render(msg)), w, h, th))
	}

	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, w))
	head := joinLeftRight(
		th.Styles.Wordmark.Render("NetWatch")+"  "+th.Styles.HeaderMode.Render("Recorded Sessions"),
		th.Styles.ValueMuted.Render(fmt.Sprintf("%d saved session(s)", len(m.sessions))),
		w,
	)

	innerW := maxInt(30, w-4)
	var rows []string
	if len(m.sessions) == 0 {
		rows = append(rows, th.Styles.ValuePrimary.Render("No saved sessions yet."))
		rows = append(rows, th.Styles.ValueMuted.Render("Open Live Monitor (2) and press R to record, or run 'netwatch survey'."))
	} else {
		rows = append(rows, th.Styles.Label.Render(fmt.Sprintf("  %-22s %-8s %-9s %-8s %-11s %s", "NAME", "MODE", "DURATION", "SAMPLES", "STATUS", "STARTED")))
		maxRows := maxInt(4, h-10)
		start := 0
		if m.cursor >= maxRows {
			start = m.cursor - maxRows + 1
		}
		cursorMark := "> "
		if !th.Glyphs.ASCII {
			cursorMark = "› "
		}
		for i := start; i < len(m.sessions) && i < start+maxRows; i++ {
			s := m.sessions[i]
			prefix := "  "
			st := th.Styles.Header
			if i == m.cursor {
				prefix = cursorMark
				st = th.Styles.ValuePrimary
			}
			name := s.Name
			if name == "" {
				name = s.ID
			}
			if s.IsDemo {
				name += " [demo]"
			}
			dur := formatHumanDuration(time.Duration(s.DurationMs) * time.Millisecond)
			started := "-"
			if !s.StartedAt.IsZero() {
				started = s.StartedAt.Local().Format("2006-01-02 15:04")
			}
			line := fmt.Sprintf("%-22s %-8s %-9s %-8d %-11s %s",
				TruncateCell(name, 22),
				TruncateCell(string(s.Mode), 8),
				TruncateCell(dur, 9),
				s.SampleCount,
				TruncateCell(string(s.Status), 11),
				started,
			)
			if i == m.cursor {
				rows = append(rows, TruncateStyled(th.Styles.Accent.Render(prefix)+st.Render(line), innerW))
			} else {
				rows = append(rows, TruncateStyled(st.Render(prefix+line), innerW))
			}
		}
	}
	panel := th.Styles.Panel.Width(w).Render(strings.Join(rows, "\n"))

	footer := sep + "\n" + formatKeyHints([]HelpBinding{
		{Key: uiUpDown(th), Desc: "Select"},
		{Key: "Enter", Desc: "Replay"},
		{Key: "Esc", Desc: "Back"},
	}, th)

	body := head + "\n" + panel
	usedH := lipgloss.Height(body) + lipgloss.Height(footer) + 1
	if h > usedH {
		body += strings.Repeat("\n", h-usedH)
	}
	v := tea.NewView(ClampFrame(body+"\n"+footer, w, h, th))
	v.AltScreen = true
	v.WindowTitle = "NetWatch — Recorded Sessions"
	return v
}

type doctorLoadedMsg struct {
	report string
	err    error
}

// DoctorViewModel renders read-only system check output asynchronously inside the TUI.
type DoctorViewModel struct {
	th      *theme.Theme
	loadFn  func(context.Context) (string, error)
	vp      viewport.Model
	loading bool
	errMsg  string
	width   int
	height  int
}

func NewDoctorViewModel(loadFn func(context.Context) (string, error), th *theme.Theme, initW, initH int) *DoctorViewModel {
	if initW <= 0 {
		initW = 100
	}
	if initH <= 0 {
		initH = 30
	}
	vp := viewport.New(viewport.WithWidth(maxInt(20, initW-4)), viewport.WithHeight(maxInt(8, initH-7)))
	return &DoctorViewModel{
		th:      th,
		loadFn:  loadFn,
		vp:      vp,
		loading: true,
		width:   initW,
		height:  initH,
	}
}

func (m *DoctorViewModel) Init() tea.Cmd {
	return m.runCheckCmd()
}

func (m *DoctorViewModel) runCheckCmd() tea.Cmd {
	if m.loadFn == nil {
		return nil
	}
	fn := m.loadFn
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		out, err := fn(ctx)
		return doctorLoadedMsg{report: out, err: err}
	}
}

func (m *DoctorViewModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.vp.SetWidth(maxInt(20, m.width-4))
		m.vp.SetHeight(maxInt(8, m.height-7))
		return m, nil
	case doctorLoadedMsg:
		m.loading = false
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			m.vp.SetContent("System check failed: " + msg.err.Error())
		} else {
			m.errMsg = ""
			m.vp.SetContent(msg.report)
		}
		return m, nil
	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "esc", "ctrl+c":
			return m, tea.Quit
		case "r":
			m.loading = true
			return m, m.runCheckCmd()
		case "up", "k":
			m.vp.ScrollUp(1)
			return m, nil
		case "down", "j":
			m.vp.ScrollDown(1)
			return m, nil
		}
	}
	return m, nil
}

func (m *DoctorViewModel) View() tea.View {
	th := m.th
	w, h := m.width, m.height
	if w <= 0 || h <= 0 {
		return tea.NewView("")
	}
	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, w))
	status := th.Styles.Healthy.Render("Ready")
	if m.loading {
		status = th.Styles.Warning.Render("Checking...")
	}
	head := joinLeftRight(
		th.Styles.Wordmark.Render("NetWatch")+"  "+th.Styles.HeaderMode.Render("System Check"),
		status,
		w,
	)
	content := m.vp.View()
	if m.loading && strings.TrimSpace(content) == "" {
		content = th.Styles.ValueMuted.Render("Checking network adapters, permissions, and probe support...")
	}
	panel := th.Styles.Panel.Width(w).Render(content)
	footer := sep + "\n" + formatKeyHints([]HelpBinding{
		{Key: uiUpDown(th), Desc: "Scroll"},
		{Key: "R", Desc: "Re-run"},
		{Key: "Esc", Desc: "Back"},
	}, th)

	body := head + "\n" + panel
	usedH := lipgloss.Height(body) + lipgloss.Height(footer) + 1
	if h > usedH {
		body += strings.Repeat("\n", h-usedH)
	}
	v := tea.NewView(ClampFrame(body+"\n"+footer, w, h, th))
	v.AltScreen = true
	v.WindowTitle = "NetWatch — System Check"
	return v
}
