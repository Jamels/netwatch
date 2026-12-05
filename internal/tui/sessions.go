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
	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, w))
	head := joinLeftRight(
		th.Styles.Wordmark.Render("NETWATCH")+"  "+th.Styles.HeaderMode.Render("SESSIONS & REPLAY"),
		th.Styles.ValueMuted.Render(fmt.Sprintf("%d recorded session(s)", len(m.sessions))),
		w,
	)

	innerW := maxInt(30, w-4)
	var rows []string
	rows = append(rows, th.Styles.SectionTitle.Render("RECORDED SESSIONS"))
	rows = append(rows, "")
	if len(m.sessions) == 0 {
		rows = append(rows, th.Styles.ValueMuted.Render("No recorded sessions found in SQLite. Start a Building Survey [1] to record."))
	} else {
		rows = append(rows, th.Styles.Label.Render(fmt.Sprintf("  %-22s %-8s %-10s %-7s %-7s %s", "SESSION ID", "MODE", "STATUS", "SAMPLES", "DUR", "NAME")))
		maxRows := maxInt(4, h-10)
		start := 0
		if m.cursor >= maxRows {
			start = m.cursor - maxRows + 1
		}
		for i := start; i < len(m.sessions) && i < start+maxRows; i++ {
			s := m.sessions[i]
			prefix := "  "
			st := th.Styles.ValuePrimary
			if i == m.cursor {
				prefix = "> "
				st = th.Styles.Secondary
			}
			dur := fmt.Sprintf("%.0fs", float64(s.DurationMs)/1000.0)
			line := fmt.Sprintf("%-22s %-8s %-10s %-7d %-7s %s",
				TruncateCell(s.ID, 22),
				TruncateCell(string(s.Mode), 8),
				TruncateCell(string(s.Status), 10),
				s.SampleCount,
				dur,
				TruncateCell(s.Name, maxInt(8, innerW-62)),
			)
			rows = append(rows, TruncateStyled(st.Render(prefix+line), innerW))
		}
	}
	panel := th.Styles.PanelFocused.Width(w).Render(strings.Join(rows, "\n"))

	footer := sep + "\n" + th.Styles.KeyCap.Render("[Up/Down]") + th.Styles.KeyDesc.Render("Select ") +
		th.Styles.KeyCap.Render("[Enter]") + th.Styles.KeyDesc.Render("Replay ") +
		th.Styles.KeyCap.Render("[Esc/Q]") + th.Styles.KeyDesc.Render("Main Menu")

	body := head + "\n" + panel
	usedH := lipgloss.Height(body) + lipgloss.Height(footer) + 1
	if h > usedH {
		body += strings.Repeat("\n", h-usedH)
	}
	v := tea.NewView(ClampFrame(body+"\n"+footer, w, h, th))
	v.AltScreen = true
	v.WindowTitle = "NetWatch — Sessions"
	return v
}

type doctorLoadedMsg struct {
	report string
	err    error
}

// DoctorViewModel renders read-only doctor output asynchronously inside the TUI.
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
			m.vp.SetContent("Doctor failed: " + msg.err.Error())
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
	status := th.Styles.Healthy.Render("[READY]")
	if m.loading {
		status = th.Styles.Warning.Render("[CHECKING...]")
	}
	head := joinLeftRight(
		th.Styles.Wordmark.Render("NETWATCH")+"  "+th.Styles.HeaderMode.Render("SYSTEM DOCTOR"),
		status,
		w,
	)
	content := m.vp.View()
	if m.loading && strings.TrimSpace(content) == "" {
		content = th.Styles.ValueMuted.Render("Running read-only OS, CoreWLAN/nl80211, OUI DB, and probe checks...")
	}
	panel := th.Styles.PanelFocused.Width(w).Render(content)
	footer := sep + "\n" + th.Styles.KeyCap.Render("[Up/Down]") + th.Styles.KeyDesc.Render("Scroll ") +
		th.Styles.KeyCap.Render("[R]") + th.Styles.KeyDesc.Render("Re-run ") +
		th.Styles.KeyCap.Render("[Esc/Q]") + th.Styles.KeyDesc.Render("Main Menu")

	body := head + "\n" + panel
	usedH := lipgloss.Height(body) + lipgloss.Height(footer) + 1
	if h > usedH {
		body += strings.Repeat("\n", h-usedH)
	}
	v := tea.NewView(ClampFrame(body+"\n"+footer, w, h, th))
	v.AltScreen = true
	v.WindowTitle = "NetWatch — Doctor"
	return v
}
