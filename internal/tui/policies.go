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
	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, w))
	head := joinLeftRight(
		th.Styles.Wordmark.Render("NETWATCH")+"  "+th.Styles.HeaderMode.Render("POLICY HISTORY & COMPARISON"),
		th.Styles.ValueMuted.Render(fmt.Sprintf("%d stored audit(s)", len(m.audits))),
		w,
	)

	innerW := maxInt(30, w-4)
	var rows []string
	rows = append(rows, th.Styles.SectionTitle.Render("HISTORICAL NETWORK POLICY AUDITS"))
	rows = append(rows, "")
	if len(m.audits) == 0 {
		rows = append(rows, th.Styles.ValueMuted.Render("No policy audits stored yet. Run [1] Network Transparency Audit from Main Menu."))
	} else {
		rows = append(rows, th.Styles.Label.Render(fmt.Sprintf("  %-20s %-14s %-10s %-11s %-8s %s",
			"AUDIT ID", "NETWORK", "FINGERPRINT", "DNS", "CAPTIVE", "MARK")))
		maxRows := maxInt(4, h-14)
		for i := 0; i < len(m.audits) && i < maxRows; i++ {
			a := m.audits[i]
			prefix := "  "
			st := th.Styles.ValuePrimary
			if i == m.cursor {
				prefix = "> "
				st = th.Styles.Secondary
			}
			mark := ""
			if i == m.compareTo {
				mark = "[BASELINE]"
			}
			line := fmt.Sprintf("%-20s %-14s %-10s %-11s %-8v %s",
				TruncateCell(a.ID, 20),
				TruncateCell(privacy.SanitizeTerminal(a.NetworkLabel), 14),
				TruncateCell(a.PolicyFingerprint, 10),
				TruncateCell(a.DNS.FilteringStatus, 11),
				a.CaptivePortal.Detected,
				mark,
			)
			rows = append(rows, TruncateStyled(st.Render(prefix+line), innerW))
		}
		if m.showDiff && len(m.audits) >= 2 && m.cursor < len(m.audits) && m.compareTo < len(m.audits) {
			a := m.audits[m.compareTo]
			b := m.audits[m.cursor]
			rows = append(rows, "", th.Styles.SectionTitle.Render(fmt.Sprintf("COMPARATIVE POLICY DIFF (%s -> %s)", a.ID, b.ID)))
			for _, d := range transparency.CompareAudits(a, b) {
				rows = append(rows, th.Styles.Accent.Render("  * "+TruncateCell(d, innerW-4)))
			}
		}
	}

	panel := th.Styles.PanelFocused.Width(w).Render(strings.Join(rows, "\n"))
	footer := sep + "\n" + th.Styles.KeyCap.Render("[Up/Down]") + th.Styles.KeyDesc.Render("Select ") +
		th.Styles.KeyCap.Render("[B]") + th.Styles.KeyDesc.Render("Set Baseline ") +
		th.Styles.KeyCap.Render("[Enter/C]") + th.Styles.KeyDesc.Render("Compare ") +
		th.Styles.KeyCap.Render("[Esc/Q]") + th.Styles.KeyDesc.Render("Main Menu")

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
