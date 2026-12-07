package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/report"
	"github.com/Jamels/netwatch/internal/theme"
	"github.com/Jamels/netwatch/internal/transparency"
)

type transparencyLoadedMsg struct {
	live   transparency.AuditReport
	stored transparency.AuditReport
	diffs  []string
	err    error
}

type transparencyExportedMsg struct {
	path string
	err  error
}

// TransparencyOptions configures the interactive Network Check view.
type TransparencyOptions struct {
	Theme       *theme.Theme
	PrivacyMode bool
	RunAudit    func(context.Context) (live transparency.AuditReport, stored transparency.AuditReport, diffs []string, err error)
	ExportAudit func(transparency.AuditReport) (string, error)
	InitWidth   int
	InitHeight  int
}

// TransparencyModel renders the Network Check & Restriction Analysis view.
type TransparencyModel struct {
	th          *theme.Theme
	privacyMode bool
	runFn       func(context.Context) (transparency.AuditReport, transparency.AuditReport, []string, error)
	exportFn    func(transparency.AuditReport) (string, error)

	vp         viewport.Model
	loading    bool
	errMsg     string
	statusNote string
	live       transparency.AuditReport
	stored     transparency.AuditReport
	diffs      []string
	hasData    bool
	tab        int // 0=Overview, 1=DNS & Ports, 2=Certificates, 3=Proxy & Portal
	width      int
	height     int
}

var transparencyTabs = []string{"1 Overview", "2 DNS & Ports", "3 Certificates", "4 Proxy & Portal"}

func NewTransparencyModel(opts TransparencyOptions) *TransparencyModel {
	w, h := opts.InitWidth, opts.InitHeight
	if w <= 0 {
		w = 100
	}
	if h <= 0 {
		h = 30
	}
	vp := viewport.New(viewport.WithWidth(maxInt(30, w-2)), viewport.WithHeight(maxInt(8, h-8)))
	m := &TransparencyModel{
		th:          opts.Theme,
		privacyMode: opts.PrivacyMode,
		runFn:       opts.RunAudit,
		exportFn:    opts.ExportAudit,
		vp:          vp,
		loading:     true,
		width:       w,
		height:      h,
	}
	m.syncViewport()
	return m
}

func (m *TransparencyModel) Init() tea.Cmd {
	return m.startAuditCmd()
}

func (m *TransparencyModel) startAuditCmd() tea.Cmd {
	if m.runFn == nil {
		return nil
	}
	fn := m.runFn
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		live, stored, diffs, err := fn(ctx)
		return transparencyLoadedMsg{live: live, stored: stored, diffs: diffs, err: err}
	}
}

func (m *TransparencyModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.syncViewport()
		return m, nil
	case transparencyLoadedMsg:
		m.loading = false
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			m.statusNote = ""
			m.syncViewport()
			return m, nil
		}
		m.errMsg = ""
		m.live = msg.live
		m.stored = msg.stored
		m.diffs = msg.diffs
		m.hasData = true
		m.statusNote = "Check complete"
		m.syncViewport()
		return m, nil
	case transparencyExportedMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
		} else {
			m.errMsg = ""
			m.statusNote = "Saved " + msg.path
		}
		return m, nil
	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "esc", "ctrl+c":
			return m, tea.Quit
		case "left", "shift+tab":
			m.tab = (m.tab + len(transparencyTabs) - 1) % len(transparencyTabs)
			m.vp.GotoTop()
			m.syncViewport()
			return m, nil
		case "right", "tab":
			m.tab = (m.tab + 1) % len(transparencyTabs)
			m.vp.GotoTop()
			m.syncViewport()
			return m, nil
		case "1":
			m.tab = 0
			m.vp.GotoTop()
			m.syncViewport()
			return m, nil
		case "2":
			m.tab = 1
			m.vp.GotoTop()
			m.syncViewport()
			return m, nil
		case "3":
			m.tab = 2
			m.vp.GotoTop()
			m.syncViewport()
			return m, nil
		case "4":
			m.tab = 3
			m.vp.GotoTop()
			m.syncViewport()
			return m, nil
		case "up", "k":
			m.vp.ScrollUp(1)
			return m, nil
		case "down", "j":
			m.vp.ScrollDown(1)
			return m, nil
		case "pgup", "b":
			m.vp.PageUp()
			return m, nil
		case "pgdown", "space":
			m.vp.PageDown()
			return m, nil
		case "s":
			m.privacyMode = !m.privacyMode
			if m.privacyMode {
				m.statusNote = "Privacy mode on"
			} else {
				m.statusNote = "Privacy mode off"
			}
			m.syncViewport()
			return m, nil
		case "r":
			m.loading = true
			m.errMsg = ""
			m.statusNote = "Running check..."
			m.syncViewport()
			return m, m.startAuditCmd()
		case "e":
			if !m.hasData || m.exportFn == nil {
				return m, nil
			}
			rep := m.stored
			fn := m.exportFn
			return m, func() tea.Msg {
				p, err := fn(rep)
				return transparencyExportedMsg{path: p, err: err}
			}
		}
	}
	return m, nil
}

func (m *TransparencyModel) activeReport() transparency.AuditReport {
	if m.privacyMode {
		return m.stored
	}
	return m.live
}

func (m *TransparencyModel) syncViewport() {
	w := maxInt(30, m.width-2)
	// Header(1) + NetLine(1) + Tabs(1) + Sep(1) + Body + Footer(2) = height
	bodyH := maxInt(6, m.height-7)
	if !m.hasData {
		bodyH = maxInt(6, m.height-6)
	}
	m.vp.SetWidth(w)
	m.vp.SetHeight(bodyH)
	m.vp.SetContentLines(m.buildBodyLines(w))
}

func (m *TransparencyModel) buildBodyLines(innerW int) []string {
	th := m.th
	var lines []string

	if m.loading && !m.hasData {
		lines = append(lines, "")
		lines = append(lines, th.Styles.ValuePrimary.Render("Running network check..."))
		lines = append(lines, th.Styles.ValueMuted.Render("Checking DNS resolution, common ports, TLS certificates, proxies, and captive portals."))
		return lines
	}
	if m.errMsg != "" && !m.hasData {
		lines = append(lines, "")
		lines = append(lines, th.Styles.Critical.Render("Check failed: "+privacy.SanitizeTerminal(m.errMsg)))
		lines = append(lines, th.Styles.ValueMuted.Render("Press R to try again, or Esc to go back."))
		return lines
	}
	if !m.hasData {
		return lines
	}

	rep := m.activeReport()

	switch m.tab {
	case 0:
		if rep.Exposure.OverallPosture != "" {
			lines = append(lines, th.Styles.SectionTitle.Render("SUMMARY"))
			posture := formatExposurePosture(rep.Exposure.OverallPosture)
			lvl := formatEvidenceLabel(rep.Exposure.Level, th)
			lines = append(lines, TruncateStyled(lvl+" "+th.Styles.ValuePrimary.Render(posture), innerW))
			for _, wl := range WrapText(rep.Exposure.Summary, maxInt(20, innerW-14)) {
				lines = append(lines, strings.Repeat(" ", 13)+th.Styles.ValueMuted.Render(wl))
			}
			lines = append(lines, "")
		}

		lines = append(lines, th.Styles.SectionTitle.Render("FINDINGS"))
		for _, f := range rep.Findings {
			title := f.Title
			if f.Level == transparency.EvidenceTheoretical {
				title = strings.TrimPrefix(title, "Theoretical ")
			}
			lvl := formatEvidenceLabel(f.Level, th)
			lines = append(lines, TruncateStyled(lvl+" "+th.Styles.ValuePrimary.Render(privacy.SanitizeTerminal(title)), innerW))
			for _, wl := range WrapText(f.Detail, maxInt(20, innerW-14)) {
				lines = append(lines, strings.Repeat(" ", 13)+th.Styles.Header.Render(wl))
			}
			if f.Evidence != "" {
				for _, el := range WrapText("Evidence: "+f.Evidence, maxInt(20, innerW-14)) {
					lines = append(lines, strings.Repeat(" ", 13)+th.Styles.ValueMuted.Render(el))
				}
			}
			lines = append(lines, "")
		}

		if len(m.diffs) > 0 {
			lines = append(lines, th.Styles.SectionTitle.Render("CHANGES SINCE PREVIOUS CHECK"))
			if len(m.diffs) == 1 && strings.HasPrefix(m.diffs[0], "No policy changes") {
				lines = append(lines, th.Styles.ValueMuted.Render("No changes detected since the previous check."))
			} else {
				for _, d := range m.diffs {
					for idx, wl := range WrapText(d, maxInt(20, innerW-4)) {
						prefix := "  " + uiBullet(th) + " "
						if idx > 0 {
							prefix = "    "
						}
						lines = append(lines, th.Styles.Secondary.Render(prefix+wl))
					}
				}
			}
		}

	case 1:
		lines = append(lines, th.Styles.SectionTitle.Render("DNS RESOLUTION"))
		dnsLine := fmt.Sprintf("Filtering: %s%sDoT (:853): %s%sDoH (:443): %s  (%s)",
			formatFilteringStatus(rep.DNS.FilteringStatus), uiDot(th),
			formatProtocolStatus(rep.DNS.DoT853Reachable), uiDot(th),
			formatProtocolStatus(rep.DNS.DoH443Reachable),
			evidenceWord(rep.DNS.Level),
		)
		for _, wl := range WrapText(dnsLine, innerW) {
			lines = append(lines, th.Styles.Header.Render(wl))
		}
		lines = append(lines, "")
		if len(rep.DNS.Queries) > 0 {
			lines = append(lines, th.Styles.Label.Render(fmt.Sprintf("%-20s %-18s %8s  %s", "DOMAIN", "RESULT", "TIME", "ADDRESSES")))
			for _, q := range rep.DNS.Queries {
				addrs := strings.Join(q.Addresses, ", ")
				if addrs == "" {
					addrs = "-"
				}
				row := fmt.Sprintf("%-20s %-18s %6.1fms  %s",
					TruncateCell(q.Domain, 20),
					TruncateCell(formatDNSQueryStatus(q.Status), 18),
					q.LatencyMs,
					addrs,
				)
				lines = append(lines, TruncateCell(row, innerW))
			}
			lines = append(lines, "")
		}

		lines = append(lines, th.Styles.SectionTitle.Render("COMMON PORTS"))
		lines = append(lines, th.Styles.Label.Render(fmt.Sprintf("%-14s %-22s %-11s %8s  %s", "PROTOCOL", "TARGET", "STATUS", "TIME", "EVIDENCE")))
		for _, p := range rep.Protocols {
			tgt := fmt.Sprintf("%s:%d", p.Target, p.Port)
			stStr := formatProtocolStatus(p.Status)
			row := fmt.Sprintf("%-14s %-22s %-11s %6.1fms  %s",
				TruncateCell(p.Name, 14),
				TruncateCell(tgt, 22),
				TruncateCell(stStr, 11),
				p.LatencyMs,
				evidenceWord(p.Level),
			)
			lines = append(lines, TruncateCell(row, innerW))
		}

	case 2:
		lines = append(lines, th.Styles.SectionTitle.Render("TLS CERTIFICATES"))
		if len(rep.TLS) == 0 {
			lines = append(lines, th.Styles.ValueMuted.Render("No TLS targets were checked."))
		}
		for _, t := range rep.TLS {
			statusText := th.Styles.Healthy.Render("Verified")
			if !t.Reachable {
				statusText = th.Styles.ValueMuted.Render("Unreachable")
			} else if t.InterceptionSuspect || !t.ChainVerified {
				statusText = th.Styles.Warning.Render("Interception suspected")
			}
			ver := nonEmptyOr(t.TLSVersion, "-")
			headLine := th.Styles.ValuePrimary.Render(fmt.Sprintf("%-22s", TruncateCell(t.Target, 22))) + "  " +
				statusText + "  " + th.Styles.Header.Render(ver) + "  " + th.Styles.ValueMuted.Render("("+evidenceWord(t.Level)+")")
			lines = append(lines, TruncateStyled(headLine, innerW))
			detail := t.Summary
			if t.CipherSuite != "" {
				detail += " (" + t.CipherSuite + ")"
			}
			for _, wl := range WrapText(detail, maxInt(20, innerW-4)) {
				lines = append(lines, "  "+th.Styles.ValueMuted.Render(wl))
			}
			lines = append(lines, "")
		}

	case 3:
		lines = append(lines, th.Styles.SectionTitle.Render("PROXIES"))
		for _, wl := range WrapText(rep.Proxy.Summary, innerW) {
			lines = append(lines, th.Styles.Header.Render(wl))
		}
		if len(rep.Proxy.ConfiguredEnvVars) > 0 {
			lines = append(lines, th.Styles.ValueMuted.Render("Environment: "+TruncateCell(strings.Join(rep.Proxy.ConfiguredEnvVars, ", "), maxInt(10, innerW-13))))
		}
		if len(rep.Proxy.ObservedHeaders) > 0 {
			lines = append(lines, th.Styles.ValueMuted.Render("HTTP headers: "+TruncateCell(strings.Join(rep.Proxy.ObservedHeaders, "; "), maxInt(10, innerW-14))))
		}

		lines = append(lines, "", th.Styles.SectionTitle.Render("CAPTIVE PORTAL"))
		cpStatus := th.Styles.Healthy.Render("None detected")
		if rep.CaptivePortal.Detected {
			cpStatus = th.Styles.Warning.Render("Captive portal detected")
		} else if rep.CaptivePortal.Level == transparency.EvidenceUnknown {
			cpStatus = th.Styles.ValueMuted.Render("Unknown")
		}
		lines = append(lines, TruncateStyled(cpStatus+"  "+th.Styles.ValueMuted.Render("("+evidenceWord(rep.CaptivePortal.Level)+")"), innerW))
		lines = append(lines, th.Styles.ValueMuted.Render("Check URL: "+TruncateCell(rep.CaptivePortal.TargetURL, maxInt(10, innerW-11))))
		for _, wl := range WrapText(rep.CaptivePortal.Summary, innerW) {
			lines = append(lines, th.Styles.Header.Render(wl))
		}
	}

	return lines
}

func (m *TransparencyModel) View() tea.View {
	th := m.th
	w, h := m.width, m.height
	if w <= 0 || h <= 0 {
		return tea.NewView("")
	}
	if w < 64 || h < 18 {
		msg := fmt.Sprintf("NetWatch - Network Check\nTerminal too small (%dx%d).", w, h)
		return tea.NewView(ClampFrame(lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, th.Styles.ModalBox.Width(minInt(w-2, 42)).Render(msg)), w, h, th))
	}

	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, w))
	var badges []string
	if m.privacyMode {
		badges = append(badges, th.Styles.Warning.Render("[PRIVACY]"))
	}
	if m.loading {
		badges = append(badges, th.Styles.Warning.Render("Checking..."))
	} else if m.errMsg != "" && !m.hasData {
		badges = append(badges, th.Styles.Critical.Render("Failed"))
	} else if m.hasData {
		badges = append(badges, th.Styles.Healthy.Render("Ready"))
	}
	head := joinLeftRight(
		th.Styles.Wordmark.Render("NetWatch")+"  "+th.Styles.HeaderMode.Render("Network Check"),
		strings.Join(badges, "  "),
		w,
	)

	var headerLines []string
	headerLines = append(headerLines, head)
	if m.hasData {
		rep := m.activeReport()
		netLine := fmt.Sprintf("%s%s%s%sGateway %s%sID %s",
			privacy.SanitizeTerminal(rep.NetworkLabel), uiDot(th),
			privacy.SanitizeTerminal(nonEmptyOr(rep.InterfaceName, "-")), uiDot(th),
			privacy.SanitizeTerminal(nonEmptyOr(rep.GatewayIP, "Unknown")), uiDot(th),
			rep.PolicyFingerprint,
		)
		headerLines = append(headerLines, th.Styles.ValueMuted.Render(TruncateCell(netLine, w)))
	}

	// Tabs bar
	var tabParts []string
	for i, t := range transparencyTabs {
		if i == m.tab {
			tabParts = append(tabParts, th.Styles.ValuePrimary.Render("["+t+"]"))
		} else {
			tabParts = append(tabParts, th.Styles.ValueMuted.Render(" "+t+" "))
		}
	}
	headerLines = append(headerLines, TruncateStyled(strings.Join(tabParts, "  "), w))
	headerLines = append(headerLines, sep)

	// Scrollable body
	bodyView := m.vp.View()

	footerKeys := formatKeyHints([]HelpBinding{
		{Key: "1-4", Desc: "Tab"},
		{Key: uiUpDown(th), Desc: "Scroll"},
		{Key: "R", Desc: "Re-run"},
		{Key: "S", Desc: "Privacy"},
		{Key: "E", Desc: "Export"},
		{Key: "Esc", Desc: "Back"},
	}, th)
	rightFoot := ""
	if m.errMsg != "" {
		rightFoot = th.Styles.Critical.Render(TruncateCell(m.errMsg, maxInt(12, w/3)))
	} else if m.statusNote != "" {
		rightFoot = th.Styles.Accent.Render(TruncateCell(m.statusNote, maxInt(12, w/3)))
	}
	footer := sep + "\n" + joinLeftRight(footerKeys, rightFoot, w)

	top := strings.Join(headerLines, "\n") + "\n" + bodyView
	usedH := lipgloss.Height(top) + lipgloss.Height(footer) + 1
	if h > usedH {
		top += strings.Repeat("\n", h-usedH)
	}
	v := tea.NewView(ClampFrame(top+"\n"+footer, w, h, th))
	v.AltScreen = true
	v.WindowTitle = "NetWatch — Network Check"
	return v
}

func evidenceWord(lvl transparency.EvidenceLevel) string {
	switch lvl {
	case transparency.EvidenceObserved:
		return "Observed"
	case transparency.EvidenceInferred:
		return "Inferred"
	case transparency.EvidenceTheoretical:
		return "Theoretical"
	default:
		return "Unknown"
	}
}

func formatEvidenceLabel(lvl transparency.EvidenceLevel, th *theme.Theme) string {
	switch lvl {
	case transparency.EvidenceObserved:
		return th.Styles.Healthy.Render("Observed    ")
	case transparency.EvidenceInferred:
		return th.Styles.Warning.Render("Inferred    ")
	case transparency.EvidenceTheoretical:
		return th.Styles.Accent.Render("Theoretical ")
	default:
		return th.Styles.ValueMuted.Render("Unknown     ")
	}
}

func formatDNSQueryStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ok":
		return "Resolved"
	case "sinkhole_suspected":
		return "Sinkhole suspected"
	case "nxdomain":
		return "Not found"
	case "timeout":
		return "Timed out"
	case "error":
		return "Error"
	default:
		return privacy.SanitizeTerminal(raw)
	}
}

func nonEmptyOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

var _ = report.RenderAuditMarkdown

