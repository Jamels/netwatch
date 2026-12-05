package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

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

// TransparencyOptions configures the interactive Network Transparency Dashboard.
type TransparencyOptions struct {
	Theme       *theme.Theme
	PrivacyMode bool
	RunAudit    func(context.Context) (live transparency.AuditReport, stored transparency.AuditReport, diffs []string, err error)
	ExportAudit func(transparency.AuditReport) (string, error)
	InitWidth   int
	InitHeight  int
}

// TransparencyModel renders the Network Transparency & Restrictive Network Dashboard.
type TransparencyModel struct {
	th          *theme.Theme
	privacyMode bool
	runFn       func(context.Context) (transparency.AuditReport, transparency.AuditReport, []string, error)
	exportFn    func(transparency.AuditReport) (string, error)

	loading     bool
	errMsg      string
	statusNote  string
	live        transparency.AuditReport
	stored      transparency.AuditReport
	diffs       []string
	hasData     bool
	tab         int // 0=Overview/Visibility, 1=DNS/Protocols, 2=TLS, 3=Proxy/Captive
	width       int
	height      int
}

var transparencyTabs = []string{"1:Overview & Visibility", "2:DNS & Protocols", "3:TLS Inspection", "4:Proxy & Captive"}

func NewTransparencyModel(opts TransparencyOptions) *TransparencyModel {
	w, h := opts.InitWidth, opts.InitHeight
	if w <= 0 {
		w = 100
	}
	if h <= 0 {
		h = 30
	}
	return &TransparencyModel{
		th:          opts.Theme,
		privacyMode: opts.PrivacyMode,
		runFn:       opts.RunAudit,
		exportFn:    opts.ExportAudit,
		loading:     true,
		width:       w,
		height:      h,
	}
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
		return m, nil
	case transparencyLoadedMsg:
		m.loading = false
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.errMsg = ""
		m.live = msg.live
		m.stored = msg.stored
		m.diffs = msg.diffs
		m.hasData = true
		m.statusNote = "Audit complete (fingerprint " + msg.live.PolicyFingerprint + ")"
		return m, nil
	case transparencyExportedMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
		} else {
			m.errMsg = ""
			m.statusNote = "Exported -> " + msg.path
		}
		return m, nil
	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "esc", "ctrl+c":
			return m, tea.Quit
		case "left", "shift+tab":
			m.tab = (m.tab + len(transparencyTabs) - 1) % len(transparencyTabs)
			return m, nil
		case "right", "tab":
			m.tab = (m.tab + 1) % len(transparencyTabs)
			return m, nil
		case "1":
			m.tab = 0
			return m, nil
		case "2":
			m.tab = 1
			return m, nil
		case "3":
			m.tab = 2
			return m, nil
		case "4":
			m.tab = 3
			return m, nil
		case "s":
			m.privacyMode = !m.privacyMode
			if m.privacyMode {
				m.statusNote = "Privacy mode ON (screen-share safe)"
			} else {
				m.statusNote = "Privacy mode OFF (recordings still redacted)"
			}
			return m, nil
		case "r":
			m.loading = true
			m.statusNote = "Running non-invasive audit..."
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

func (m *TransparencyModel) View() tea.View {
	th := m.th
	w, h := m.width, m.height
	if w <= 0 || h <= 0 {
		return tea.NewView("")
	}
	if w < 64 || h < 18 {
		msg := fmt.Sprintf("NETWATCH TRANSPARENCY\nTerminal too small (%dx%d).", w, h)
		return tea.NewView(ClampFrame(lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, th.Styles.ModalBox.Width(minInt(w-2, 42)).Render(msg)), w, h, th))
	}

	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, w))
	badges := ""
	if m.privacyMode {
		badges += " " + th.Styles.Warning.Render("[PRIVACY]")
	}
	if m.loading {
		badges += " " + th.Styles.Warning.Render("[AUDITING...]")
	} else if m.hasData {
		badges += " " + th.Styles.Healthy.Render("[READY]")
	}
	head := joinLeftRight(
		th.Styles.Wordmark.Render("NETWATCH")+"  "+th.Styles.HeaderMode.Render("NETWORK TRANSPARENCY"),
		strings.TrimSpace(badges),
		w,
	)

	// Tabs bar
	var tabParts []string
	for i, t := range transparencyTabs {
		if i == m.tab {
			tabParts = append(tabParts, th.Styles.Secondary.Render("["+t+"]"))
		} else {
			tabParts = append(tabParts, th.Styles.ValueMuted.Render(" "+t+" "))
		}
	}
	tabLine := TruncateStyled(strings.Join(tabParts, " "), w)

	innerW := maxInt(30, w-4)
	var bodyLines []string
	if m.loading && !m.hasData {
		bodyLines = append(bodyLines, th.Styles.ValueMuted.Render("Running bounded, non-invasive transparency checks against approved destinations..."))
		bodyLines = append(bodyLines, th.Styles.ValueMuted.Render("Checks: DNS filtering, protocol reachability, TLS cert chain, proxy & captive portal."))
	} else if m.hasData {
		rep := m.activeReport()
		netLine := fmt.Sprintf("Network: %s  |  Interface: %s  |  Gateway: %s  |  Policy FP: %s",
			privacy.SanitizeTerminal(rep.NetworkLabel),
			privacy.SanitizeTerminal(rep.InterfaceName),
			privacy.SanitizeTerminal(nonEmptyOr(rep.GatewayIP, "Unknown")),
			rep.PolicyFingerprint,
		)
		bodyLines = append(bodyLines, th.Styles.Header.Render(TruncateCell(netLine, innerW)), "")

		switch m.tab {
		case 0:
			if rep.Exposure.OverallPosture != "" {
				bodyLines = append(bodyLines, th.Styles.SectionTitle.Render("PRIVACY EXPOSURE POSTURE"))
				lvlBadge := formatEvidenceBadge(rep.Exposure.Level, th)
				postureLine := lvlBadge + " " + th.Styles.ValuePrimary.Render(privacy.SanitizeTerminal(rep.Exposure.OverallPosture)+": ") +
					th.Styles.ValueMuted.Render(TruncateCell(rep.Exposure.Summary, maxInt(16, innerW-28)))
				bodyLines = append(bodyLines, TruncateStyled(postureLine, innerW), "")
			}
			bodyLines = append(bodyLines, th.Styles.SectionTitle.Render("TRANSPARENCY & OPERATOR VISIBILITY FINDINGS"))
			for _, f := range rep.Findings {
				lvlBadge := formatEvidenceBadge(f.Level, th)
				line := lvlBadge + " " + th.Styles.ValuePrimary.Render(privacy.SanitizeTerminal(f.Title)+": ") +
					th.Styles.ValueMuted.Render(TruncateCell(f.Detail, maxInt(16, innerW-24)))
				bodyLines = append(bodyLines, TruncateStyled(line, innerW))
			}
			if len(m.diffs) > 0 {
				bodyLines = append(bodyLines, "", th.Styles.SectionTitle.Render("POLICY CHANGES SINCE PREVIOUS AUDIT"))
				for _, d := range m.diffs {
					bodyLines = append(bodyLines, th.Styles.Secondary.Render("  * "+TruncateCell(d, innerW-4)))
				}
			}

		case 1:
			bodyLines = append(bodyLines, th.Styles.SectionTitle.Render("DNS FILTERING & RESOLUTION"))
			bodyLines = append(bodyLines, TruncateCell(fmt.Sprintf("  Status: %s [%s] | DoT(:853)=%s | DoH(:443)=%s",
				rep.DNS.FilteringStatus, rep.DNS.Level, rep.DNS.DoT853Reachable, rep.DNS.DoH443Reachable), innerW))
			for _, q := range rep.DNS.Queries {
				addrs := strings.Join(q.Addresses, ",")
				if addrs == "" {
					addrs = "-"
				}
				bodyLines = append(bodyLines, TruncateCell(fmt.Sprintf("  %-20s %-18s %6.1fms  %s",
					q.Domain, q.Status, q.LatencyMs, addrs), innerW))
			}
			bodyLines = append(bodyLines, "", th.Styles.SectionTitle.Render("APPROVED PROTOCOL REACHABILITY"))
			for _, p := range rep.Protocols {
				bodyLines = append(bodyLines, TruncateCell(fmt.Sprintf("  %-14s %-18s :%-5d %-10s %6.1fms [%s]",
					p.Name, p.Target, p.Port, p.Status, p.LatencyMs, p.Level), innerW))
			}

		case 2:
			bodyLines = append(bodyLines, th.Styles.SectionTitle.Render("TLS CERTIFICATE INSPECTION"))
			for _, t := range rep.TLS {
				cipher := ""
				if t.CipherSuite != "" {
					cipher = " " + t.CipherSuite
				}
				bodyLines = append(bodyLines, TruncateCell(fmt.Sprintf("  %-22s verified=%-5v suspect=%-5v [%s]%s",
					t.Target, t.ChainVerified, t.InterceptionSuspect, t.Level, cipher), innerW))
				bodyLines = append(bodyLines, th.Styles.ValueMuted.Render(TruncateCell("    "+t.Summary, innerW)))
			}

		case 3:
			bodyLines = append(bodyLines, th.Styles.SectionTitle.Render("PROXIES & CAPTIVE PORTALS"))
			bodyLines = append(bodyLines, TruncateCell("  Proxy Summary: "+rep.Proxy.Summary, innerW))
			if len(rep.Proxy.ConfiguredEnvVars) > 0 {
				bodyLines = append(bodyLines, TruncateCell("  Env Vars:      "+strings.Join(rep.Proxy.ConfiguredEnvVars, ", "), innerW))
			}
			if len(rep.Proxy.ObservedHeaders) > 0 {
				bodyLines = append(bodyLines, TruncateCell("  HTTP Headers:  "+strings.Join(rep.Proxy.ObservedHeaders, "; "), innerW))
			}
			bodyLines = append(bodyLines, "", TruncateCell(fmt.Sprintf("  Captive Portal Check (%s): detected=%v [%s]",
				rep.CaptivePortal.TargetURL, rep.CaptivePortal.Detected, rep.CaptivePortal.Level), innerW))
			bodyLines = append(bodyLines, th.Styles.ValueMuted.Render(TruncateCell("    "+rep.CaptivePortal.Summary, innerW)))
		}
	}

	panel := th.Styles.PanelFocused.Width(w).Render(strings.Join(bodyLines, "\n"))
	footerKeys := th.Styles.KeyCap.Render("[1-4/Tab]") + th.Styles.KeyDesc.Render("View ") +
		th.Styles.KeyCap.Render("[R]") + th.Styles.KeyDesc.Render("Re-run ") +
		th.Styles.KeyCap.Render("[S]") + th.Styles.KeyDesc.Render("Privacy ") +
		th.Styles.KeyCap.Render("[E]") + th.Styles.KeyDesc.Render("Export ") +
		th.Styles.KeyCap.Render("[Esc/Q]") + th.Styles.KeyDesc.Render("Menu")
	rightFoot := ""
	if m.errMsg != "" {
		rightFoot = th.Styles.Critical.Render(TruncateCell(m.errMsg, maxInt(12, w/3)))
	} else if m.statusNote != "" {
		rightFoot = th.Styles.Accent.Render(TruncateCell(m.statusNote, maxInt(12, w/3)))
	}
	footer := sep + "\n" + joinLeftRight(footerKeys, rightFoot, w)

	body := strings.Join([]string{head, tabLine, panel}, "\n")
	usedH := lipgloss.Height(body) + lipgloss.Height(footer) + 1
	if h > usedH {
		body += strings.Repeat("\n", h-usedH)
	}
	v := tea.NewView(ClampFrame(body+"\n"+footer, w, h, th))
	v.AltScreen = true
	v.WindowTitle = "NetWatch — Network Transparency"
	return v
}

func formatEvidenceBadge(lvl transparency.EvidenceLevel, th *theme.Theme) string {
	switch lvl {
	case transparency.EvidenceObserved:
		return th.Styles.Healthy.Render("[OBSERVED]   ")
	case transparency.EvidenceInferred:
		return th.Styles.Warning.Render("[INFERRED]   ")
	case transparency.EvidenceTheoretical:
		return th.Styles.Secondary.Render("[THEORETICAL]")
	default:
		return th.Styles.ValueMuted.Render("[UNKNOWN]    ")
	}
}

func nonEmptyOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

var _ = report.RenderAuditMarkdown
