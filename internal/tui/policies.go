package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/theme"
	"github.com/Jamels/netwatch/internal/transparency"
)

// PoliciesModel displays stored network policy audits and comparative policy diffs.
type PoliciesModel struct {
	th        *theme.Theme
	audits    []transparency.AuditReport
	cursor    int
	compareTo int
	showDiff  bool
	width     int
	height    int
}

func NewPoliciesModel(audits []transparency.AuditReport, th *theme.Theme, initW, initH int) *PoliciesModel {
	if initW <= 0 {
		initW = 100
	}
	if initH <= 0 {
		initH = 30
	}
	cmp := 1
	if len(audits) < 2 {
		cmp = 0
	}
	return &PoliciesModel{
		th:        th,
		audits:    audits,
		compareTo: cmp,
		width:     initW,
		height:    initH,
	}
}

func (m *PoliciesModel) Init() tea.Cmd { return nil }

func (m *PoliciesModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil
	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "esc", "ctrl+c":
			if m.showDiff {
				m.showDiff = false
				return m, nil
			}
			return m, tea.Quit
		case "up", "k":
			if len(m.audits) > 0 {
				m.cursor = (m.cursor - 1 + len(m.audits)) % len(m.audits)
			}
			return m, nil
		case "down", "j":
			if len(m.audits) > 0 {
				m.cursor = (m.cursor + 1) % len(m.audits)
			}
			return m, nil
		case "b":
			m.compareTo = m.cursor
			return m, nil
		case "enter", "c":
			if len(m.audits) >= 2 {
				m.showDiff = !m.showDiff
			}
			return m, nil
		}
	}
	return m, nil
}

func (m *PoliciesModel) View() tea.View {
	th := m.th
	w, h := m.width, m.height
	if w <= 0 || h <= 0 {
		return tea.NewView("")
	}
	if w < 64 || h < 18 {
		msg := fmt.Sprintf("NetWatch - Policy History\nTerminal too small (%dx%d).", w, h)
		return tea.NewView(ClampFrame(lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, th.Styles.ModalBox.Width(minInt(w-2, 42)).Render(msg)), w, h, th))
	}

	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, w))
	head := joinLeftRight(
		th.Styles.Wordmark.Render("NetWatch")+"  "+th.Styles.HeaderMode.Render("Policy History"),
		th.Styles.ValueMuted.Render(fmt.Sprintf("%d saved check(s)", len(m.audits))),
		w,
	)

	innerW := maxInt(30, w-4)
	var rows []string
	if len(m.audits) == 0 {
		rows = append(rows, th.Styles.ValuePrimary.Render("No network checks saved yet."))
		rows = append(rows, th.Styles.ValueMuted.Render("Run Network Check (1) from the main menu, or run 'netwatch audit'."))
	} else {
		rows = append(rows, th.Styles.Label.Render(fmt.Sprintf("  %-18s %-15s %-15s %-9s %s",
			"DATE / CHECK", "NETWORK", "DNS FILTERING", "CAPTIVE", "ROLE")))
		maxRows := maxInt(4, h-14)
		start := 0
		if m.cursor >= maxRows {
			start = m.cursor - maxRows + 1
		}
		cursorMark := "> "
		if !th.Glyphs.ASCII {
			cursorMark = "› "
		}
		for i := start; i < len(m.audits) && i < start+maxRows; i++ {
			a := m.audits[i]
			prefix := "  "
			st := th.Styles.Header
			if i == m.cursor {
				prefix = cursorMark
				st = th.Styles.ValuePrimary
			}
			when := a.ID
			if !a.Timestamp.IsZero() {
				when = a.Timestamp.Local().Format("2006-01-02 15:04")
			}
			captive := "No"
			if a.CaptivePortal.Detected {
				captive = "Yes"
			}
			role := ""
			if i == m.compareTo {
				role = "Baseline"
			}
			line := fmt.Sprintf("%-18s %-15s %-15s %-9s %s",
				TruncateCell(when, 18),
				TruncateCell(privacy.SanitizeTerminal(a.NetworkLabel), 15),
				TruncateCell(formatFilteringStatus(a.DNS.FilteringStatus), 15),
				captive,
				role,
			)
			if i == m.cursor {
				rows = append(rows, TruncateStyled(th.Styles.Accent.Render(prefix)+st.Render(line), innerW))
			} else {
				rows = append(rows, TruncateStyled(st.Render(prefix+line), innerW))
			}
		}

		if len(m.audits) >= 2 {
			if m.showDiff && m.cursor < len(m.audits) && m.compareTo < len(m.audits) {
				a := m.audits[m.compareTo]
				b := m.audits[m.cursor]
				rows = append(rows, "")
				rows = append(rows, th.Styles.SectionTitle.Render(fmt.Sprintf("COMPARISON (%s %s %s)",
					TruncateCell(a.ID, 18), uiArrow(th), TruncateCell(b.ID, 18))))
				for _, d := range transparency.CompareAudits(a, b) {
					for idx, wl := range WrapText(d, maxInt(20, innerW-4)) {
						p := "  " + uiBullet(th) + " "
						if idx > 0 {
							p = "    "
						}
						rows = append(rows, th.Styles.Accent.Render(p+wl))
					}
				}
			} else {
				rows = append(rows, "", th.Styles.ValueMuted.Render("Press Enter to compare the selected check against the baseline (B to change baseline)."))
			}
		}
	}

	panel := th.Styles.Panel.Width(w).Render(strings.Join(rows, "\n"))
	footer := sep + "\n" + formatKeyHints([]HelpBinding{
		{Key: uiUpDown(th), Desc: "Select"},
		{Key: "B", Desc: "Set baseline"},
		{Key: "Enter", Desc: "Compare"},
		{Key: "Esc", Desc: "Back"},
	}, th)

	body := head + "\n" + panel
	usedH := lipgloss.Height(body) + lipgloss.Height(footer) + 1
	if h > usedH {
		body += strings.Repeat("\n", h-usedH)
	}
	v := tea.NewView(ClampFrame(body+"\n"+footer, w, h, th))
	v.AltScreen = true
	v.WindowTitle = "NetWatch — Policy History"
	return v
}
