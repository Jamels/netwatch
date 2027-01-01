package tui

import (
	"fmt"
	"image/color"
	"os"
	"runtime"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
	"github.com/Jamels/netwatch/internal/diagnose/reports"
	"github.com/charmbracelet/x/ansi"
)

var version = "0.1.0"

type theme struct {
	canvas, surface, foreground, muted, rule, accent, success, warning, failure color.Color
}

var grid = theme{
	lipgloss.Color("#080B10"), lipgloss.Color("#10242D"), lipgloss.Color("#DCECF2"), lipgloss.Color("#94A3B8"),
	lipgloss.Color("#304752"), lipgloss.Color("#55DDF5"), lipgloss.Color("#65CFA0"), lipgloss.Color("#FFB547"), lipgloss.Color("#FF3545"),
}
var light = theme{
	lipgloss.Color("#F5F8FB"), lipgloss.Color("#E0EEF4"), lipgloss.Color("#12252F"), lipgloss.Color("#435A67"),
	lipgloss.Color("#A0B2BE"), lipgloss.Color("#006377"), lipgloss.Color("#006345"), lipgloss.Color("#804600"), lipgloss.Color("#A1132D"),
}

func (m *model) themeName() string {
	if m.opts.Theme != "" {
		return m.opts.Theme
	}
	return m.cfg.Theme
}

func (m *model) palette() theme {
	_, noColor := os.LookupEnv("NO_COLOR")
	if m.opts.NoColor || m.themeName() == "mono" || noColor || os.Getenv("TERM") == "dumb" {
		return theme{}
	}
	if m.themeName() == "light" || m.themeName() == "auto" && !m.dark {
		return light
	}
	return grid
}

func paint(s string, c color.Color) string {
	if c == nil {
		return s
	}
	return lipgloss.NewStyle().Foreground(c).Render(s)
}

func statusColor(status diagnostics.Status, t theme) color.Color {
	switch status {
	case diagnostics.Pass:
		return t.success
	case diagnostics.Fail:
		return t.failure
	case diagnostics.Denied, diagnostics.Timeout, diagnostics.Inconclusive, diagnostics.Canceled:
		return t.warning
	case diagnostics.Running:
		return t.accent
	default:
		return t.muted
	}
}

func outcomeColor(outcome string, t theme) color.Color {
	switch outcome {
	case diagnostics.Available:
		return t.success
	case diagnostics.Unreachable:
		return t.failure
	case diagnostics.ExplicitDenied, diagnostics.TimedOut, diagnostics.Indeterminate:
		return t.warning
	default:
		return t.muted
	}
}

func (m *model) clip(s string, w int) string {
	ellipsis := "…"
	if m.opts.ASCII {
		ellipsis = "..."
	}
	return ansi.Truncate(s, max(1, w), ellipsis)
}

func (m *model) widthText(s string) string {
	if !m.opts.ASCII {
		return s
	}
	return strings.NewReplacer("—", "-", "–", "-", "…", "...", "→", "->", "·", "/", "─", "-").Replace(s)
}

func keyHint(k, text string) string {
	names := map[string]string{
		enter: "Enter", escape: "Esc", up: "Up", down: "Down", up + "/" + down: "Up/Down",
		interrupt: "Ctrl+C", quit: "Q", "pgup": "PgUp", "pgdown": "PgDn",
	}
	if v, ok := names[k]; ok {
		k = v
	}
	return "[" + k + "] " + text
}

func hintsJoin(gap string, values ...string) string {
	out := make([]string, 0, len(values)/2)
	for i := 0; i+1 < len(values); i += 2 {
		out = append(out, keyHint(values[i], values[i+1]))
	}
	return strings.Join(out, gap)
}

func hints(values ...string) string {
	return hintsJoin("   ", values...)
}

func (m *model) kv(label, value string, labelW, w int, t theme, valColor color.Color) []string {
	value = strings.TrimSpace(diagnostics.Clean(value, 8192))
	if value == "" {
		return nil
	}
	pad := labelW
	if len(label)+2 > pad {
		pad = len(label) + 2
	}
	prefix := label + strings.Repeat(" ", pad-len(label))
	indent := strings.Repeat(" ", pad)
	textW := max(16, w-pad)
	wrapped := strings.Split(ansi.Wrap(m.widthText(value), textW, ""), "\n")
	out := make([]string, 0, len(wrapped))
	for i, part := range wrapped {
		if i == 0 {
			out = append(out, paint(prefix, t.muted)+paint(part, valColor))
		} else {
			out = append(out, indent+paint(part, valColor))
		}
	}
	return out
}

func (m *model) pickLine(selected bool, keyLabel, text string, w int, t theme) string {
	mark := " "
	if selected {
		mark = ">"
	}
	text = m.widthText(text)
	maxText := max(1, w-4-ansi.StringWidth(keyLabel))
	text = m.clip(text, maxText)
	if selected && t.surface != nil {
		line := mark + " " + keyLabel + "  " + text
		fill := max(0, min(w, ansi.StringWidth(line)+1)-ansi.StringWidth(line))
		base := lipgloss.NewStyle().Background(t.surface)
		return base.Render(mark+" ") + base.Foreground(t.accent).Render(keyLabel) + base.Render("  "+text+strings.Repeat(" ", fill))
	}
	return mark + " " + paint(keyLabel, t.accent) + "  " + text
}

func (m *model) highlightRow(selected bool, rendered string, plainW, w int, t theme) string {
	if !selected || t.surface == nil {
		return rendered
	}
	fill := max(0, min(w, plainW+1)-plainW)
	return lipgloss.NewStyle().Background(t.surface).Render(ansi.Strip(rendered) + strings.Repeat(" ", fill))
}

func (m *model) footer(w int, scrollable bool) string {
	switch m.page {
	case menu:
		return hints("1-7", "Select", up+"/"+down, "Navigate", question, "Help", zero, "Exit")
	case target, edit, rename:
		return hints(enter, "Continue", escape, "Back", interrupt, "Exit")
	case scope:
		surveyRoot := m.mode == diagnostics.SurveyMode && m.pendingSurvey.Mode == "" && !m.fromSaved
		if surveyRoot {
			if scrollable {
				if w < 80 {
					return hintsJoin("  ", enter, "Run", "P", "Profile", up+"/"+down, "Scroll", escape, "Back", zero, "Menu")
				}
				return hints(enter, "Run checks", "P", "Load profile", up+"/"+down, "Scroll", escape, "Back", zero, "Menu")
			}
			return hints(enter, "Run checks", "P", "Load profile", escape, "Back", zero, "Menu")
		}
		if scrollable {
			return hints(enter, "Run checks", up+"/"+down, "Scroll", escape, "Back", zero, "Menu")
		}
		return hints(enter, "Run checks", escape, "Back", zero, "Menu")
	case running:
		return hints(escape, "Cancel", interrupt, "Exit")
	case result:
		if m.session.Mode == diagnostics.SurveyMode {
			if w < 66 {
				return hints("Enter", "Detail", "R", "Repeat", "E", "Export", zero, "Menu")
			}
			return hints("Enter", "Evidence", "R", "Repeat", "E", "Export", escape, "Back", zero, "Menu")
		}
		if scrollable {
			return hints("1-3", "Select", "pgup/pgdown", "Scroll", escape, "Back", zero, "Menu")
		}
		return hints("1-3", "Select", escape, "Back", zero, "Menu")
	case evidence:
		items := []string{}
		if len(m.session.Probes) > 1 {
			items = append(items, "Left/Right", "Stage")
		}
		if scrollable {
			items = append(items, up+"/"+down, "Scroll")
		}
		items = append(items, escape, "Back", zero, "Menu")
		return hints(items...)
	case comparison:
		if scrollable {
			return hints("E", "Export", up+"/"+down, "Scroll", escape, "Back", zero, "Menu")
		}
		return hints("E", "Export", escape, "Back", zero, "Menu")
	case compare:
		return hints(enter, "Compare", up+"/"+down, "Navigate", escape, "Back", zero, "Menu")
	case list:
		if len(m.rows) == 0 {
			return hints("1-2", "Start", escape, "Back", zero, "Menu")
		}
		if m.opts.Demo {
			if len(m.rows) >= 2 {
				return hints(enter, "Open", "C", "Compare", "E", "Export", escape, "Back", zero, "Menu")
			}
			return hints(enter, "Open", "E", "Export", escape, "Back", zero, "Menu")
		}
		if len(m.rows) >= 2 {
			if w >= 86 {
				return hintsJoin("  ", enter, "Open", "C", "Compare", "E", "Export", "R", "Rename", "N", "Network", "D", "Delete", zero, "Menu")
			}
			return hintsJoin(" ", enter, "Open", "C", "Compare", "E", "Export", "R", "Rename", "N", "Net", "D", "Del", zero, "Menu")
		}
		if w >= 72 {
			return hintsJoin("  ", enter, "Open", "E", "Export", "R", "Rename", "N", "Network", "D", "Delete", zero, "Menu")
		}
		return hintsJoin(" ", enter, "Open", "E", "Export", "R", "Rename", "N", "Net", "D", "Del", zero, "Menu")
	case settings:
		return hints("1-5", "Change", enter, "Select", escape, "Back", zero, "Menu")
	case pickSetting:
		rng := "1-4"
		if m.setting == 2 {
			rng = "1-2"
		}
		return hints(rng, "Select", enter, "Save", escape, "Back", zero, "Menu")
	case export:
		return hints("1-2", "Export", enter, "Select", escape, "Back", zero, "Menu")
	case del:
		return hints("1-2", "Select", enter, "Confirm", escape, "Back", zero, "Menu")
	case busy:
		return hints(interrupt, "Exit")
	case failure:
		if m.retry != nil {
			return hints(enter, "Retry", escape, "Back", zero, "Menu")
		}
		return hints(escape, "Back", zero, "Menu")
	case help:
		if scrollable {
			return hints(up+"/"+down, "Scroll", escape, "Back", zero, "Menu")
		}
		return hints(escape, "Back", zero, "Menu")
	}
	return hints(escape, "Back", zero, "Menu")
}

func (m *model) View() tea.View {
	t := m.palette()
	if m.tooSmall() {
		s := "TRACR · Resize terminal to at least 48 × 16"
		if m.opts.Demo {
			s = "TRACR / DEMO · Resize terminal"
		}
		v := tea.NewView(m.clip(m.widthText(s), m.width) + "\n" + m.clip(hints(escape, "Back", interrupt, "Exit"), m.width))
		v.AltScreen = true
		return v
	}
	pad := 2
	if m.width < 80 {
		pad = 1
	}
	w := min(100, m.width-2*pad)
	h := m.height
	header := m.title()
	right := ""
	if m.page == menu {
		right = "v" + version
	}
	if m.page == result {
		right = reports.Badge(m.session)
	}
	if m.page == running {
		if m.plan.Mode == diagnostics.SurveyMode {
			right = fmt.Sprintf("%d of %d", len(m.session.Probes), len(m.plan.Survey))
		} else {
			right = fmt.Sprintf("%d of %d", len(m.session.Probes), 4*len(m.plan.Targets)+m.localCount())
		}
	}
	if m.opts.Demo {
		if right != "" {
			right = "DEMO / " + right
		} else {
			right = "DEMO"
		}
	}
	header = m.clip(header, w-ansi.StringWidth(right)-2)
	gap := max(1, w-ansi.StringWidth(header)-ansi.StringWidth(right))
	if right != "" {
		header = paint(header, t.accent) + strings.Repeat(" ", gap) + paint(right, t.muted)
	} else {
		header = paint(header, t.accent)
	}
	line := "─"
	if m.opts.ASCII {
		line = "-"
	}
	rule := paint(strings.Repeat(line, w), t.rule)
	lines := []string{header}
	if m.page == menu {
		lines = append(lines, paint("Terminal network diagnostics", t.muted))
	}
	lines = append(lines, rule, "")
	room := h - len(lines) - 3
	bodyH := room
	if m.notice != "" {
		bodyH = max(1, room-2)
	}
	body := m.body(w, bodyH, t)
	if m.notice != "" {
		nc := t.warning
		switch m.noticeLevel {
		case noticeSuccess:
			nc = t.success
		case noticeInfo:
			nc = t.muted
		}
		body = append(body, "", paint(m.clip(m.widthText(m.notice), w), nc))
	}
	scrollable := len(body) > room
	if scrollable {
		offset := m.scroll
		if m.page == list || m.page == compare || m.page == menu || m.page == settings || m.page == pickSetting || m.isEditing() {
			offset = 0
		}
		if m.page == running {
			offset = max(0, len(body)-room)
		}
		start := min(offset, max(0, len(body)-room))
		end := min(len(body), start+room)
		body = append([]string(nil), body[start:end]...)
	}
	lines = append(lines, body...)
	for len(lines) < h-3 {
		lines = append(lines, "")
	}
	lines = append(lines, rule)
	lines = append(lines, paint(m.clip(m.widthText(m.footer(w, scrollable)), w), t.muted))
	for i, s := range lines {
		if s != "" {
			lines[i] = strings.Repeat(" ", pad) + m.clip(m.widthText(s), w)
		}
	}
	v := tea.NewView(strings.Join(lines, "\n"))
	v.AltScreen = true
	v.BackgroundColor = t.canvas
	v.ForegroundColor = t.foreground
	if m.isEditing() {
		if c := m.input.Cursor(); c != nil {
			c.X += pad + 10
			c.Y = 3
			v.Cursor = c
		}
	}
	return v
}

func (m *model) localCount() int {
	if m.plan.Local {
		return 4
	}
	return 0
}

func splitSurveySummary(summary string) (counts, caveat string) {
	if summary == "" {
		return "", ""
	}
	if i := strings.Index(summary, ". "); i >= 0 {
		return summary[:i+1], strings.TrimSpace(summary[i+2:])
	}
	return summary, ""
}

func (m *model) surveyRows(w, h int, t theme) []string {
	var lines []string
	add := func(s string) { lines = append(lines, s) }
	long := func(s string, c color.Color) {
		for _, part := range strings.Split(ansi.Wrap(m.widthText(diagnostics.Clean(s, 8192)), w, ""), "\n") {
			add(paint(part, c))
		}
	}
	var probes []diagnostics.Probe
	if m.page == running {
		probes = m.session.Probes
		if m.active.Stage != "" {
			long(fmt.Sprintf("Running %02d  %s", m.active.Endpoint, m.active.Stage), t.accent)
		} else {
			add(paint("Starting survey…", t.muted))
		}
	} else {
		counts, caveat := splitSurveySummary(m.session.SurveySummary)
		if counts != "" {
			long(counts, t.foreground)
		}
		if caveat != "" {
			long(caveat, t.muted)
		}
		if line := networkLine(m.session); line != "" {
			long(line, t.muted)
		}
		probes = m.session.Probes
	}
	add("")
	wide := w >= 72
	const colTest = 20
	const colOutcome = 17
	evW := max(12, w-colTest-colOutcome-4)
	rowStr := func(test, outcome, evidence string) string {
		return fmt.Sprintf("%-*s  %-*s  %s", colTest, m.clip(test, colTest), colOutcome, m.clip(outcome, colOutcome), m.clip(evidence, evW))
	}
	if wide {
		add(paint(rowStr("Test", "Outcome", "Evidence"), t.muted))
	} else {
		add(paint("Test / Outcome · Evidence", t.muted))
	}

	var detail []string
	if m.page == result && len(probes) > 0 && m.row < len(probes) {
		p := probes[m.row]
		if p.Endpoint > 0 && p.Endpoint <= len(m.session.Targets) {
			detail = append(detail, m.kv("Target", m.session.Targets[p.Endpoint-1], 16, w, t, t.foreground)...)
		}
		detail = append(detail, m.kv("Evidence", p.Observation, 16, w, t, t.foreground)...)
		detail = append(detail, m.kv("Interpretation", p.Interpretation, 16, w, t, t.muted)...)
		if p.AltSvcH3 != "" {
			detail = append(detail, m.kv("Alt-Svc", "HTTP/3 "+p.AltSvcH3, 16, w, t, t.muted)...)
		}
	}

	per := 1
	if !wide {
		per = 3
	}
	reserved := len(lines) + 1
	if len(detail) > 0 {
		reserved += 1 + len(detail)
	}
	count := max(1, (h-reserved)/per)
	from := max(0, len(probes)-count)
	if m.page != running {
		from = min(from, max(0, m.row-count+1))
	}
	for i := from; i < min(len(probes), from+count); i++ {
		p := probes[i]
		mark := " "
		selected := m.page == result && i == m.row
		if selected {
			mark = ">"
		}
		label := fmt.Sprintf("%s %02d  %s", mark, p.Endpoint, p.Stage)
		c := outcomeColor(p.Outcome, t)
		if wide {
			plain := rowStr(label, p.Outcome, p.Observation)
			styled := fmt.Sprintf("%-*s  %s  %s",
				colTest, m.clip(label, colTest),
				paint(fmt.Sprintf("%-*s", colOutcome, m.clip(p.Outcome, colOutcome)), c),
				m.clip(p.Observation, evW))
			if selected && t.surface != nil {
				base := lipgloss.NewStyle().Background(t.surface)
				fill := max(0, min(w, ansi.StringWidth(plain)+1)-ansi.StringWidth(plain))
				styled = base.Render(fmt.Sprintf("%-*s  ", colTest, m.clip(label, colTest))) +
					base.Foreground(c).Render(fmt.Sprintf("%-*s", colOutcome, m.clip(p.Outcome, colOutcome))) +
					base.Render("  "+m.clip(p.Observation, evW)+strings.Repeat(" ", fill))
			}
			add(styled)
		} else {
			head := label + " · " + p.Outcome
			add(m.highlightRow(selected, paint(head, c), ansi.StringWidth(head), w, t))
			add("  " + m.clip(p.Observation, w-2))
			add("  " + paint(m.clip(p.Interpretation, w-2), t.muted))
		}
	}
	if m.page == result && len(probes) > count {
		add(paint(fmt.Sprintf("Rows %d–%d of %d", from+1, min(len(probes), from+count), len(probes)), t.muted))
	}
	if len(detail) > 0 {
		add("")
		lines = append(lines, detail...)
	}
	return lines
}

func networkLine(s diagnostics.Session) string {
	var fields []string
	if s.FriendlyNetwork != "" {
		fields = append(fields, s.FriendlyNetwork)
	}
	if n := s.Network; n != nil {
		if n.Name != "" {
			fields = append(fields, "Wi-Fi: "+n.Name)
		}
		if n.Interface != "" {
			fields = append(fields, "Interface: "+n.Interface)
		}
		if n.Gateway != "" {
			fields = append(fields, "Gateway: "+n.Gateway)
		}
	}
	return diagnostics.Clean(strings.Join(fields, "  ·  "), 512)
}

func (m *model) settingDisplayValue(i int) string {
	switch i {
	case 0:
		if m.cfg.Target == "" {
			return defaultDestination + " (default)"
		}
		return m.cfg.Target
	case 1:
		return fmt.Sprintf("%d s", m.cfg.Timeout)
	case 2:
		if m.cfg.Raw {
			return "Keep raw metadata"
		}
		return "Redacted"
	case 3:
		switch m.cfg.Theme {
		case "grid":
			return "Grid (dark)"
		case "light":
			return "Light"
		case "mono":
			return "Monochrome"
		case "auto":
			return "Auto"
		default:
			return m.cfg.Theme
		}
	case 4:
		if m.cfg.Retention == 0 {
			return "Never"
		}
		return fmt.Sprintf("%d days", m.cfg.Retention)
	}
	return ""
}

func (m *model) renderStageTable(probes []diagnostics.Probe, multiTarget bool, w int, t theme) []string {
	var out []string
	stageW := max(12, w-26)
	out = append(out, paint(fmt.Sprintf("%-*s %9s %14s", stageW, "Stage", "Time", "Result"), t.muted))
	for _, p := range probes {
		stage := p.Stage
		if multiTarget && p.Endpoint > 0 {
			stage = fmt.Sprintf("%d / %s", p.Endpoint, stage)
		}
		c := statusColor(p.Status, t)
		elapsed := m.widthText(reports.Elapsed(p))
		value := reports.Value(p)
		row := fmt.Sprintf("%-*s %s %s",
			stageW, m.clip(stage, stageW),
			strings.Repeat(" ", max(0, 9-ansi.StringWidth(elapsed)))+paint(elapsed, t.muted),
			strings.Repeat(" ", max(0, 14-ansi.StringWidth(value)))+paint(value, c))
		out = append(out, row)
	}
	return out
}

func (m *model) renderLocalTable(probes []diagnostics.Probe, w int, t theme) []string {
	var out []string
	const stageW = 15
	const statusW = 12
	obsW := max(14, w-stageW-statusW-3)
	out = append(out, paint("Local network", t.accent))
	for _, p := range probes {
		c := statusColor(p.Status, t)
		val := reports.Value(p)
		obs := m.clip(m.widthText(p.Observation), obsW)
		obsPad := strings.Repeat(" ", max(0, obsW-ansi.StringWidth(obs)))
		valPad := strings.Repeat(" ", max(0, statusW-ansi.StringWidth(val)))
		out = append(out, fmt.Sprintf("%-*s  %s%s %s", stageW, m.clip(p.Stage, stageW), obs, obsPad, valPad+paint(val, c)))
	}
	return out
}

func (m *model) renderCertSummary(p diagnostics.Probe, started time.Time, w int, t theme) []string {
	var out []string
	out = append(out, paint("Certificate", t.accent))
	trustCol := t.warning
	if p.Trust == "validated" {
		trustCol = t.success
	} else if p.Trust == "failed" {
		trustCol = t.failure
	}
	hostCol := t.warning
	if p.Hostname == "validated" {
		hostCol = t.success
	} else if p.Hostname == "failed" {
		hostCol = t.failure
	}
	out = append(out, m.kv("Trust", p.Trust, 13, w, t, trustCol)...)
	out = append(out, m.kv("Hostname", p.Hostname, 13, w, t, hostCol)...)
	if ver, alpn, show := reports.TLSNegotiation(p); show {
		out = append(out, m.kv("Protocol", ver+" / ALPN "+alpn, 13, w, t, t.foreground)...)
	}
	if len(p.Chain) > 0 {
		leaf := p.Chain[0]
		out = append(out, m.kv("Subject", leaf.Subject, 13, w, t, t.foreground)...)
		out = append(out, m.kv("Issuer", leaf.Issuer, 13, w, t, t.foreground)...)
		validity := leaf.NotBefore.Format("2006-01-02") + " to " + leaf.NotAfter.Format("2006-01-02")
		valColor := t.foreground
		if leaf.NotAfter.Before(started) {
			validity += " (expired)"
			valColor = t.failure
		} else if leaf.NotAfter.Sub(started) < 30*24*time.Hour {
			validity += " (expires within 30 days)"
			valColor = t.warning
		}
		out = append(out, m.kv("Validity", validity, 13, w, t, valColor)...)
		if len(p.Chain) > 1 {
			out = append(out, m.kv("Chain", fmt.Sprintf("%d certificates", len(p.Chain)), 13, w, t, t.muted)...)
		}
	}
	return out
}

func (m *model) body(w, h int, t theme) []string {
	var lines []string
	add := func(s string) { lines = append(lines, s) }
	long := func(s string, c color.Color) {
		s = diagnostics.Clean(s, 8192)
		for _, part := range strings.Split(ansi.Wrap(m.widthText(s), w, ""), "\n") {
			add(paint(part, c))
		}
	}
	pick := func(i int, n, label string) {
		add(m.pickLine(i == m.row, n, label, w, t))
	}

	switch m.page {
	case menu:
		add(paint("Diagnostics", t.muted))
		for i := 0; i <= profileModule; i++ {
			item := modules[i]
			text := item.label
			if w >= 64 && item.hint != "" {
				pad := max(2, 22-ansi.StringWidth(item.label))
				hint := m.clip(item.hint, max(12, w-4-22-2))
				if i == m.row {
					text = item.label + strings.Repeat(" ", pad) + hint
				} else {
					text = item.label + strings.Repeat(" ", pad) + paint(hint, t.muted)
				}
			}
			pick(i, fmt.Sprint(i+1), text)
		}
		add("")
		add(paint("History & settings", t.muted))
		for i := savedModule; i < len(modules); i++ {
			item := modules[i]
			n := fmt.Sprint(i + 1)
			if i == len(modules)-1 {
				n = zero
			}
			text := item.label
			if w >= 64 && item.hint != "" {
				pad := max(2, 22-ansi.StringWidth(item.label))
				hint := m.clip(item.hint, max(12, w-4-22-2))
				if i == m.row {
					text = item.label + strings.Repeat(" ", pad) + hint
				} else {
					text = item.label + strings.Repeat(" ", pad) + paint(hint, t.muted)
				}
			}
			pick(i, n, text)
		}

	case target, edit, rename:
		label := "Target"
		if m.page == edit {
			switch m.setting {
			case 0:
				label = "Target"
			case 1:
				label = "Seconds"
			case 4:
				label = "Days"
			default:
				label = "Value"
			}
		} else if m.page == rename {
			label = "Label"
			if m.namingNetwork {
				label = "Network"
			}
		} else if m.mode == modules[profileModule].mode || m.mode == diagnostics.SurveyMode {
			label = "Profile"
		}
		field := paint("[", t.accent) + " " + ansi.Strip(m.input.View()) + " " + paint("]", t.accent)
		add(fmt.Sprintf("%-8s%s", label, field))
		add("")
		if m.page == edit {
			long(m.fieldDescription(), t.foreground)
		} else if m.page == rename {
			if m.namingNetwork {
				long("Local label for this network (stored locally; omitted from exports).", t.foreground)
				long("Leave blank to clear.", t.muted)
			} else {
				long("Display name for this report in Saved reports (omitted from default exports).", t.foreground)
			}
		} else {
			switch m.mode {
			case diagnostics.SurveyMode:
				long("Enter the path to a v1 survey profile JSON (see testdata/network-policy.survey.json).", t.foreground)
				long("Leave blank to use the built-in default survey.", t.muted)
			case modules[profileModule].mode:
				long("Enter the path to a v1 application profile JSON (see testdata/self-hosted.profile.json).", t.foreground)
				long("Every endpoint is shown for confirmation before any request is sent.", t.muted)
			case modules[diagnoseModule].mode:
				long("Enter a hostname or URL to check alongside your local network configuration.", t.foreground)
				long("Inspects interfaces, route, DNS and proxy, then traces the target.", t.muted)
			case modules[certModule].mode:
				long("Enter an HTTPS hostname or URL to inspect its TLS certificate chain.", t.foreground)
				long("Uses your system trust store. Nothing is sent until you confirm.", t.muted)
			default:
				long("Enter a hostname or URL (e.g. example.com or https://example.com/health).", t.foreground)
				long("Checks DNS, TCP, TLS and HTTP. Nothing is sent until you confirm.", t.muted)
			}
		}

	case scope:
		if m.plan.Mode == diagnostics.SurveyMode || m.pendingSurvey.Mode == diagnostics.SurveyMode {
			plan := m.plan
			if m.pendingSurvey.Mode == diagnostics.SurveyMode {
				plan = m.pendingSurvey
			}
			lines = append(lines, m.kv("Profile", plan.Profile, 11, w, t, t.foreground)...)
			lines = append(lines, m.kv("Timeout", fmt.Sprintf("%d s per test", int(plan.Timeout.Seconds())), 11, w, t, t.foreground)...)
			lines = append(lines, m.kv("Route", "System-selected; respects HTTP(S) proxy env; no direct fallback", 11, w, t, t.muted)...)
			add("")
			add(paint(fmt.Sprintf("Planned checks (%d)", len(plan.Survey)), t.accent))
			for _, check := range plan.Survey {
				long(fmt.Sprintf("%02d  %-15s  %s", check.Endpoint, check.Test, plan.SurveyScope(check)), t.foreground)
			}
			add("")
			long("No redirects, credentials or unlisted ports. Only test authorized destinations.", t.muted)
			if m.opts.Demo {
				add(paint("Offline demo — no network requests will be sent.", t.accent))
			}
			break
		}
		if m.plan.Profile != "" {
			lines = append(lines, m.kv("Profile", m.plan.Profile, 11, w, t, t.foreground)...)
			if m.plan.Description != "" {
				lines = append(lines, m.kv("Summary", m.plan.Description, 11, w, t, t.muted)...)
			}
		}
		lines = append(lines, m.kv("Timeout", fmt.Sprintf("%d s per stage", int(m.plan.Timeout.Seconds())), 11, w, t, t.foreground)...)
		lines = append(lines, m.kv("Route", "System-selected; respects HTTP(S) proxy env; no redirects or auth", 11, w, t, t.muted)...)
		if m.plan.Local {
			lines = append(lines, m.kv("Local", "Interfaces, default route, DNS resolvers and proxy env", 11, w, t, t.foreground)...)
		}
		add("")
		add(paint("Planned checks", t.accent))
		for i, target := range m.plan.Targets {
			expected := ""
			if target.Expected != 0 {
				expected = fmt.Sprintf(" · expect HTTP %d", target.Expected)
			}
			long(fmt.Sprintf("%d  HEAD %s  (%s%s)", i+1, target.URL.String(), target.Checks(), expected), t.foreground)
		}
		add("")
		long("Only test services and networks you are authorized to test.", t.muted)
		if m.opts.Demo {
			add(paint("Offline demo — no network requests will be sent.", t.accent))
		}

	case running, result:
		if m.session.Mode == diagnostics.SurveyMode {
			lines = m.surveyRows(w, h, t)
			break
		}
		if line := networkLine(m.session); m.page == result && line != "" {
			long(line, t.muted)
			add("")
		}
		probes := m.session.Probes
		if m.page == running {
			probes = append([]diagnostics.Probe(nil), probes...)
			if m.active.Stage != "" {
				probes = append(probes, m.active)
			}
			for i := range m.plan.Targets {
				for _, stage := range []string{"DNS", "TCP", "TLS", "HTTP"} {
					found := false
					for _, p := range probes {
						if p.Endpoint == i+1 && p.Stage == stage {
							found = true
							break
						}
					}
					if stage == "DNS" {
						for _, p := range probes {
							if p.Endpoint == i+1 && p.Stage == "Route" {
								found = true
								break
							}
						}
					}
					if !found {
						probes = append(probes, diagnostics.Probe{Endpoint: i + 1, Stage: stage, Status: diagnostics.Pending})
					}
				}
			}
		}

		var localProbes, remoteProbes []diagnostics.Probe
		for _, p := range probes {
			if p.Endpoint == 0 {
				localProbes = append(localProbes, p)
			} else {
				remoteProbes = append(remoteProbes, p)
			}
		}

		if len(localProbes) > 0 {
			lines = append(lines, m.renderLocalTable(localProbes, w, t)...)
			add("")
		}
		if len(m.session.Targets) > 0 {
			title := strings.Join(m.session.Targets, "  /  ")
			if len(localProbes) > 0 {
				add(paint("Target check", t.accent) + "  " + m.clip(title, max(12, w-14)))
			} else {
				add(m.clip(title, w))
			}
		}
		if len(remoteProbes) > 0 {
			lines = append(lines, m.renderStageTable(remoteProbes, len(m.session.Targets) > 1, w, t)...)
		}
		add("")
		if m.page == running {
			if m.active.Stage != "" {
				add(paint(fmt.Sprintf("Waiting for %s. Timeout: %d s.", m.active.Stage, m.session.TimeoutSeconds), t.muted))
			} else {
				add(paint("Running local checks and preparing probes…", t.muted))
			}
		} else {
			var tlsProbe *diagnostics.Probe
			if m.session.Mode == modules[certModule].mode {
				for i := range m.session.Probes {
					if m.session.Probes[i].Stage == "TLS" {
						tlsProbe = &m.session.Probes[i]
						break
					}
				}
			}
			showCert := tlsProbe != nil && tlsProbe.Status != diagnostics.Skipped && (tlsProbe.Trust != "" || len(tlsProbe.Chain) > 0 || tlsProbe.TLSVersion != "")
			if showCert {
				lines = append(lines, m.renderCertSummary(*tlsProbe, m.session.Started, w, t)...)
			}
			f := primary(m.session)
			showFinding := !showCert || (f != nil && m.session.Probes[f.Probe].Status != diagnostics.Pass)
			if showFinding {
				if showCert {
					add("")
				}
				add(paint("Finding", t.accent))
				if f != nil {
					long(f.Summary, t.foreground)
					if f.Limitation != "" {
						long(f.Limitation, t.muted)
					}
				} else {
					long("No conclusive observations were recorded.", t.muted)
				}
			}
			add("")
			for i, v := range []string{"View evidence", "Export report", "Repeat check"} {
				pick(i, fmt.Sprint(i+1), v)
			}
		}

	case evidence:
		p := m.session.Probes[m.evidenceIndex]
		val := reports.Value(p)
		valCol := statusColor(p.Status, t)
		if p.Outcome != "" {
			valCol = outcomeColor(p.Outcome, t)
		}
		add(paint(fmt.Sprintf("Stage %d of %d", m.evidenceIndex+1, len(m.session.Probes)), t.muted) + "   " + paint(val, valCol))
		add("")
		labelW := 13
		if p.Outcome != "" {
			labelW = 16
		}
		lines = append(lines, m.kv("Observation", p.Observation, labelW, w, t, t.foreground)...)
		lines = append(lines, m.kv("Source", p.Source, labelW, w, t, t.foreground)...)
		if p.Endpoint > 0 && p.Endpoint <= len(m.session.Routes) {
			lines = append(lines, m.kv("Route", m.session.Routes[p.Endpoint-1], labelW, w, t, t.foreground)...)
		}
		lines = append(lines, m.kv("Elapsed", reports.Elapsed(p), labelW, w, t, t.foreground)...)
		if p.Outcome != "" {
			if p.Endpoint > 0 && p.Endpoint <= len(m.session.Targets) {
				lines = append(lines, m.kv("Destination", m.session.Targets[p.Endpoint-1], labelW, w, t, t.foreground)...)
			}
			lines = append(lines, m.kv("Interpretation", p.Interpretation, labelW, w, t, t.muted)...)
			if p.AltSvcH3 != "" {
				lines = append(lines, m.kv("Alt-Svc h3", p.AltSvcH3, labelW, w, t, t.muted)...)
			}
		}
		for _, f := range m.session.Findings {
			if f.Probe == m.evidenceIndex {
				lines = append(lines, m.kv("Confidence", f.Confidence, labelW, w, t, t.muted)...)
				break
			}
		}
		lines = append(lines, m.kv("Limitations", p.Limitation, labelW, w, t, t.muted)...)
		if p.Detail != "" {
			add("")
			lines = append(lines, m.kv("Detail", p.Detail, labelW, w, t, t.foreground)...)
		}
		ver, alpn, showTLS := reports.TLSNegotiation(p)
		if p.Trust != "" || p.Hostname != "" || showTLS {
			add("")
			trustCol := t.foreground
			if p.Trust == "validated" {
				trustCol = t.success
			} else if p.Trust == "failed" {
				trustCol = t.failure
			}
			hostCol := t.foreground
			if p.Hostname == "validated" {
				hostCol = t.success
			} else if p.Hostname == "failed" {
				hostCol = t.failure
			}
			lines = append(lines, m.kv("Trust", p.Trust, labelW, w, t, trustCol)...)
			lines = append(lines, m.kv("Hostname", p.Hostname, labelW, w, t, hostCol)...)
			if showTLS {
				lines = append(lines, m.kv("Protocol", ver+" / ALPN "+alpn, labelW, w, t, t.foreground)...)
			}
		}
		for i, c := range p.Chain {
			add("")
			add(paint(fmt.Sprintf("Certificate %d", i+1), t.accent))
			lines = append(lines, m.kv("Subject", c.Subject, labelW, w, t, t.foreground)...)
			lines = append(lines, m.kv("Issuer", c.Issuer, labelW, w, t, t.foreground)...)
			lines = append(lines, m.kv("Names", strings.Join(c.Names, ", "), labelW, w, t, t.foreground)...)
			lines = append(lines, m.kv("SHA-256", c.Fingerprint, labelW, w, t, t.muted)...)
			lines = append(lines, m.kv("Validity", c.NotBefore.Format("2006-01-02")+" to "+c.NotAfter.Format("2006-01-02"), labelW, w, t, t.foreground)...)
			at := m.session.Started
			if c.NotAfter.Before(at) {
				lines = append(lines, m.kv("Warning", "Expired when observed.", labelW, w, t, t.failure)...)
			} else if c.NotAfter.Sub(at) < 30*24*time.Hour {
				lines = append(lines, m.kv("Warning", "Expires within 30 days of observation.", labelW, w, t, t.warning)...)
			}
		}

	case list, compare:
		if len(m.rows) == 0 {
			add("No saved reports yet.")
			add(paint("Completed and canceled runs are saved here automatically.", t.muted))
			add("")
			pick(0, "1", "Network survey")
			pick(1, "2", "Trace connection")
			break
		}
		hdrReserved := 1
		if m.page == compare {
			add(paint("Comparing against ", t.muted) + paint(m.baseLabel, t.accent) + paint(" ("+m.base[:min(8, len(m.base))]+"). Select a second report.", t.muted))
			add("")
			hdrReserved = 3
		}
		labelW := max(10, w-34)
		add(paint(fmt.Sprintf("  %-9s %-*s %-10s  %s", "ID", labelW, "Report", "Date", "Status"), t.muted))
		count := max(1, h-hdrReserved-1)
		first := max(0, m.row-count+1)
		for i := first; i < min(len(m.rows), first+count); i++ {
			r := m.rows[i]
			selected := i == m.row
			mark := " "
			if selected {
				mark = ">"
			}
			title := rowTitle(r)
			if m.page == compare && r.ID == m.base {
				title += " [base]"
			}
			label := m.clip(diagnostics.Clean(title, 160), labelW)
			padding := strings.Repeat(" ", max(0, labelW-ansi.StringWidth(label)))
			st := "Complete"
			stCol := t.success
			if r.Partial {
				st = "Partial"
				stCol = t.warning
			}
			shortID := r.ID[:min(8, len(r.ID))]
			dateStr := r.Date[:min(10, len(r.Date))]
			plain := fmt.Sprintf("%s %-9s %s%s %-10s  %s", mark, shortID, label, padding, dateStr, st)
			if selected && t.surface != nil {
				base := lipgloss.NewStyle().Background(t.surface)
				fill := max(0, min(w, ansi.StringWidth(plain)+1)-ansi.StringWidth(plain))
				styled := base.Render(fmt.Sprintf("%s %-9s %s%s %-10s  ", mark, shortID, label, padding, dateStr)) +
					base.Foreground(stCol).Render(st) + base.Render(strings.Repeat(" ", fill))
				add(styled)
			} else {
				add(fmt.Sprintf("%s %s %s%s %s  %s", mark, paint(fmt.Sprintf("%-9s", shortID), t.muted), label, padding, paint(fmt.Sprintf("%-10s", dateStr), t.muted), paint(st, stCol)))
			}
		}
		if len(m.rows) > count {
			add(paint(fmt.Sprintf("Rows %d–%d of %d", first+1, min(len(m.rows), first+count), len(m.rows)), t.muted))
		}

	case comparison:
		localLabel := func(id, label, network string, partial bool) string {
			name := displaySessionLabel(label)
			if name == "" {
				name = id
			}
			if network != "" {
				name = diagnostics.Clean(network, 80) + " · " + name
			}
			short := id[:min(8, len(id))]
			if name != id {
				name += " (" + short + ")"
			}
			if partial {
				name += " [partial]"
			}
			return name
		}
		lines = append(lines, m.kv("Baseline", localLabel(m.diff.Baseline, m.diff.BaselineLabel, m.diff.BaselineNetwork, m.diff.BaselinePartial), 13, w, t, t.foreground)...)
		lines = append(lines, m.kv("Comparison", localLabel(m.diff.Comparison, m.diff.ComparisonLabel, m.diff.ComparisonNetwork, m.diff.ComparisonPartial), 13, w, t, t.foreground)...)
		add("")
		checkWord := "comparable checks"
		if m.diff.Count == 1 {
			checkWord = "comparable check"
		}
		changeWord := "changed observations"
		if len(m.diff.Changed) == 1 {
			changeWord = "changed observation"
		}
		add(fmt.Sprintf("%d %s · %d %s.", m.diff.Count, checkWord, len(m.diff.Changed), changeWord))
		add(paint("Differences do not establish a policy change.", t.muted))
		if len(m.diff.Changed) > 0 {
			add("")
			add(paint("Changed", t.accent))
			if w >= 72 {
				const chkW = 20
				valW := max(16, (w-chkW-4)/2)
				add(paint(fmt.Sprintf("%-*s  %-*s  %s", chkW, "Check", valW, "Baseline", "Comparison"), t.muted))
				for _, d := range m.diff.Changed {
					add(fmt.Sprintf("%-*s  %-*s  %s", chkW, m.clip(d.Check, chkW), valW, m.clip(m.widthText(d.Baseline), valW), m.clip(m.widthText(d.Comparison), valW)))
				}
			} else {
				for _, d := range m.diff.Changed {
					long(d.Check+": "+d.Baseline+" → "+d.Comparison, t.foreground)
				}
			}
		}
		if len(m.diff.Incomparable) > 0 {
			add("")
			add(paint("Not directly comparable", t.warning))
			for _, s := range m.diff.Incomparable {
				long(s, t.muted)
			}
		}

	case export:
		add("Redacted by default (omits hostnames, IPs and network names).")
		add(paint("Writes to the current directory without overwriting existing files.", t.muted))
		add("")
		pick(0, "1", fmt.Sprintf("%-10s %s", "Markdown", m.exportPath("markdown")))
		pick(1, "2", fmt.Sprintf("%-10s %s", "JSON", m.exportPath("json")))

	case del:
		title := displaySessionLabel(m.rows[m.selected].Label)
		long(fmt.Sprintf("Delete %q? This removes it from local storage and cannot be undone.", title), t.foreground)
		add("")
		pick(0, "1", "Cancel")
		pick(1, "2", "Delete recording")

	case settings:
		for i, label := range settingNames {
			val := m.settingDisplayValue(i)
			pick(i, fmt.Sprint(i+1), fmt.Sprintf("%-17s %s", label, diagnostics.Clean(val, 2048)))
		}
		add("")
		long("Changes apply immediately to new runs; default exports are always redacted.", t.muted)

	case pickSetting:
		if m.setting == 2 {
			add("Choose how new recordings are stored locally in SQLite:")
			add("")
			opts := []struct{ name, desc string }{
				{"Redacted (recommended)", "Endpoint numbers only; omits hostnames, IPs and certs"},
				{"Keep raw metadata", "Retains hostnames, IPs, certificates and network info locally"},
			}
			for i, o := range opts {
				text := o.name
				if w >= 68 {
					text = fmt.Sprintf("%-24s %s", o.name, m.clip(o.desc, max(12, w-30)))
				}
				pick(i, fmt.Sprint(i+1), text)
			}
			add("")
			long("Default Markdown and JSON exports remain redacted either way.", t.muted)
		} else {
			add("Select terminal color theme:")
			add("")
			opts := []struct{ name, desc string }{
				{"Grid (dark)", "High-contrast dark palette"},
				{"Light", "Light canvas palette"},
				{"Monochrome", "No color styling"},
				{"Auto", "Follow terminal background"},
			}
			for i, o := range opts {
				text := fmt.Sprintf("%-14s %s", o.name, o.desc)
				pick(i, fmt.Sprint(i+1), text)
			}
			add("")
			long("CLI flags (--theme, --no-color) and NO_COLOR override this setting.", t.muted)
		}

	case failure:
		long(m.err, t.failure)
		if m.errHint != "" {
			add("")
			long(m.errHint, t.muted)
		}

	case busy:
		msg := m.busyText
		if msg == "" {
			msg = "Working…"
		}
		add(paint(msg, t.muted))

	case help:
		add(paint(string(m.previous), t.accent))
		add("")
		switch m.previous {
		case menu:
			long("Choose a diagnostic mode by number or arrow keys. Nothing is sent until you confirm scope.", t.foreground)
			add("")
			lines = append(lines, m.kv("1–7", "Open mode directly", 14, w, t, t.foreground)...)
			lines = append(lines, m.kv("Up/Down", "Move selection", 14, w, t, t.foreground)...)
			lines = append(lines, m.kv("Enter", "Open highlighted item", 14, w, t, t.foreground)...)
		case scope:
			long("Review every destination and check before sending any network traffic.", t.foreground)
			add("")
			lines = append(lines, m.kv("Enter", "Confirm and start checks", 14, w, t, t.foreground)...)
			if m.mode == diagnostics.SurveyMode {
				lines = append(lines, m.kv("P", "Load a custom survey JSON profile", 14, w, t, t.foreground)...)
			}
		case result:
			if m.session.Mode == diagnostics.SurveyMode {
				long("Inspect individual check outcomes, repeat a single check, or export a redacted report.", t.foreground)
				add("")
				lines = append(lines, m.kv("Up/Down", "Select row and view detail below", 14, w, t, t.foreground)...)
				lines = append(lines, m.kv("Enter / 1", "Open full evidence for selected row", 14, w, t, t.foreground)...)
				lines = append(lines, m.kv("R / 3", "Re-run just the selected check", 14, w, t, t.foreground)...)
				lines = append(lines, m.kv("E / 2", "Export redacted Markdown or JSON", 14, w, t, t.foreground)...)
			} else {
				long("Inspect per-stage evidence, export a redacted report, or repeat this check.", t.foreground)
				add("")
				lines = append(lines, m.kv("1–3", "View evidence, export, or repeat", 14, w, t, t.foreground)...)
			}
		case evidence:
			long("Shows observed data, its measurement source, and known limitations.", t.foreground)
			add("")
			lines = append(lines, m.kv("Left/Right", "Switch between stages", 14, w, t, t.foreground)...)
			lines = append(lines, m.kv("Up/Down", "Scroll long certificates or details", 14, w, t, t.foreground)...)
		case list, compare:
			long("Manage locally saved recordings or compare any two compatible runs.", t.foreground)
			add("")
			lines = append(lines, m.kv("Enter", "Open report (or select comparison)", 14, w, t, t.foreground)...)
			lines = append(lines, m.kv("C", "Start comparing against selected row", 14, w, t, t.foreground)...)
			lines = append(lines, m.kv("E / R / N / D", "Export, rename, name network, or delete", 14, w, t, t.foreground)...)
		case comparison:
			long("Compares compatible observations between two recordings without inferring policy intent.", t.foreground)
			add("")
			lines = append(lines, m.kv("E", "Export comparison as Markdown or JSON", 14, w, t, t.foreground)...)
		case settings, pickSetting:
			long("Configure default destination, stage timeout, local SQLite metadata retention, theme and cleanup.", t.foreground)
			add("")
			lines = append(lines, m.kv("1–5 / Enter", "Edit or pick a setting", 14, w, t, t.foreground)...)
		default:
			long("Use the shortcuts shown in the footer below.", t.foreground)
		}
		add("")
		add(paint("Global shortcuts", t.accent))
		lines = append(lines, m.kv("Esc", "Back one screen (cancels running probes)", 14, w, t, t.foreground)...)
		lines = append(lines, m.kv("0", "Return to main menu (or exit on menu)", 14, w, t, t.foreground)...)
		lines = append(lines, m.kv("Q / Ctrl+C", "Exit cleanly", 14, w, t, t.foreground)...)
		add("")
		add(paint(fmt.Sprintf("TRACR v%s · %s/%s · Local SQLite only · No telemetry", version, runtime.GOOS, runtime.GOARCH), t.muted))
	}
	return lines
}

func primary(s diagnostics.Session) *diagnostics.Finding {
	for _, f := range s.Findings {
		switch s.Probes[f.Probe].Status {
		case diagnostics.Fail, diagnostics.Denied, diagnostics.Timeout, diagnostics.Canceled:
			return &f
		}
	}
	if len(s.Findings) > 0 {
		return &s.Findings[0]
	}
	return nil
}
