package tui

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/textinput"
	"charm.land/lipgloss/v2"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/statistics"
	"github.com/Jamels/netwatch/internal/theme"
)

type modalKind int

const (
	modalNone modalKind = iota
	modalLocation
	modalExport
	modalHelp
	modalIdentity
	modalAlias
	modalDistribution
)

var exportFormats = []string{"markdown", "csv", "json", "bundle"}
var aliasKinds = []string{"Access Point", "Router / GW", "Saved Aliases"}

func newThemedTextInput(placeholder string, th *theme.Theme) textinput.Model {
	ti := textinput.New()
	ti.Placeholder = placeholder
	ti.CharLimit = 80
	ti.SetWidth(36)
	s := textinput.DefaultStyles(!th.Palette.IsLight)
	if !th.NoColor {
		s.Focused.Prompt = th.Styles.Secondary
		s.Focused.Text = th.Styles.ValuePrimary
		s.Focused.Placeholder = th.Styles.ValueMuted
	}
	ti.SetStyles(s)
	return ti
}

func renderModalOverlay(base string, modal string, width, height int) string {
	// Place modal cleanly centered within width x height.
	return lipgloss.Place(width, height, lipgloss.Center, lipgloss.Center, modal)
}

func renderLocationModal(ti textinput.Model, recent []string, selectedIdx int, width int, th *theme.Theme) string {
	boxW := minInt(58, maxInt(36, width-6))
	innerW := boxW - 6
	ti.SetWidth(maxInt(16, innerW-4))

	var b strings.Builder
	b.WriteString(th.Styles.Wordmark.Render("MARK PHYSICAL LOCATION") + "\n")
	b.WriteString(th.Styles.ValueMuted.Render("Sampling continues uninterrupted in background.") + "\n\n")
	b.WriteString(ti.View() + "\n")
	if len(recent) > 0 {
		b.WriteString("\n" + th.Styles.SectionTitle.Render("RECENT / QUICK LABELS (Up/Down + Enter if blank)") + "\n")
		for i, lbl := range recent {
			prefix := "  "
			line := TruncateCell(lbl, innerW-4)
			if i == selectedIdx {
				prefix = "> "
				b.WriteString(th.Styles.Secondary.Render(prefix+line) + "\n")
			} else {
				b.WriteString(th.Styles.ValueMuted.Render(prefix+line) + "\n")
			}
		}
	}
	b.WriteString("\n" + th.Styles.KeyCap.Render("[Enter]") + " " + th.Styles.KeyDesc.Render("Confirm") + "  " +
		th.Styles.KeyCap.Render("[Esc]") + " " + th.Styles.KeyDesc.Render("Cancel"))

	return th.Styles.ModalBox.Width(boxW).Render(b.String())
}

func renderExportModal(ti textinput.Model, fmtIdx int, errMsg string, width int, th *theme.Theme) string {
	boxW := minInt(64, maxInt(40, width-6))
	innerW := boxW - 6
	ti.SetWidth(maxInt(20, innerW-4))

	var b strings.Builder
	b.WriteString(th.Styles.Wordmark.Render("EXPORT SESSION REPORT") + "\n\n")
	b.WriteString(th.Styles.SectionTitle.Render("FORMAT (Left/Right or Tab to switch):") + "\n")
	var tabs []string
	for i, f := range exportFormats {
		if i == fmtIdx {
			tabs = append(tabs, th.Styles.Secondary.Render("["+strings.ToUpper(f)+"]"))
		} else {
			tabs = append(tabs, th.Styles.ValueMuted.Render(" "+f+" "))
		}
	}
	b.WriteString(strings.Join(tabs, " ") + "\n\n")
	b.WriteString(th.Styles.SectionTitle.Render("OUTPUT PATH:") + "\n")
	b.WriteString(ti.View() + "\n")
	if errMsg != "" {
		b.WriteString("\n" + th.Styles.Critical.Render("ERROR: "+TruncateCell(errMsg, innerW)) + "\n")
	}
	b.WriteString("\n" + th.Styles.KeyCap.Render("[Enter]") + " " + th.Styles.KeyDesc.Render("Export") + "  " +
		th.Styles.KeyCap.Render("[Left/Right]") + " " + th.Styles.KeyDesc.Render("Format") + "  " +
		th.Styles.KeyCap.Render("[Esc]") + " " + th.Styles.KeyDesc.Render("Cancel"))

	return th.Styles.ModalBox.Width(boxW).Render(b.String())
}

func renderAliasModal(ti textinput.Model, kindIdx int, apTarget, routerTarget string, rows []AliasRow, selIdx int, errMsg string, width int, th *theme.Theme) string {
	boxW := minInt(70, maxInt(46, width-6))
	innerW := boxW - 6
	ti.SetWidth(maxInt(20, innerW-4))

	var b strings.Builder
	b.WriteString(th.Styles.Wordmark.Render("AP & ROUTER ALIAS MANAGEMENT") + "\n\n")
	var tabs []string
	for i, k := range aliasKinds {
		if i == kindIdx {
			tabs = append(tabs, th.Styles.Secondary.Render("["+strings.ToUpper(k)+"]"))
		} else {
			tabs = append(tabs, th.Styles.ValueMuted.Render(" "+k+" "))
		}
	}
	b.WriteString(strings.Join(tabs, " ") + "\n\n")

	if kindIdx == 2 {
		if len(rows) == 0 {
			b.WriteString(th.Styles.ValueMuted.Render("No saved AP or router aliases yet.") + "\n")
		} else {
			maxShow := minInt(8, len(rows))
			start := 0
			if selIdx >= maxShow {
				start = selIdx - maxShow + 1
			}
			for i := start; i < len(rows) && i < start+maxShow; i++ {
				r := rows[i]
				prefix := "  "
				st := th.Styles.ValuePrimary
				if i == selIdx {
					prefix = "> "
					st = th.Styles.Secondary
				}
				line := fmt.Sprintf("%-6s %-19s %s", strings.ToUpper(r.Kind), TruncateCell(r.Key, 19), TruncateCell(r.Alias, maxInt(8, innerW-29)))
				b.WriteString(st.Render(prefix+line) + "\n")
			}
		}
		if errMsg != "" {
			b.WriteString("\n" + th.Styles.Critical.Render("ERROR: "+TruncateCell(errMsg, innerW)) + "\n")
		}
		b.WriteString("\n" + th.Styles.KeyCap.Render("[D]") + " " + th.Styles.KeyDesc.Render("Delete") + "  " +
			th.Styles.KeyCap.Render("[Tab]") + " " + th.Styles.KeyDesc.Render("Switch") + "  " +
			th.Styles.KeyCap.Render("[Esc]") + " " + th.Styles.KeyDesc.Render("Close"))
		return th.Styles.ModalBox.Width(boxW).Render(b.String())
	}

	target := apTarget
	if kindIdx == 1 {
		target = routerTarget
	}
	if target == "" {
		target = "(unavailable on current connection)"
	}
	b.WriteString(th.Styles.Label.Render("IDENTIFIER: ") + th.Styles.ValuePrimary.Render(TruncateCell(target, maxInt(10, innerW-12))) + "\n\n")
	b.WriteString(th.Styles.SectionTitle.Render("FRIENDLY NAME (saved locally with [manual] source):") + "\n")
	b.WriteString(ti.View() + "\n")
	if errMsg != "" {
		b.WriteString("\n" + th.Styles.Critical.Render("ERROR: "+TruncateCell(errMsg, innerW)) + "\n")
	}
	b.WriteString("\n" + th.Styles.KeyCap.Render("[Enter]") + " " + th.Styles.KeyDesc.Render("Save Alias") + "  " +
		th.Styles.KeyCap.Render("[Tab]") + " " + th.Styles.KeyDesc.Render("Switch") + "  " +
		th.Styles.KeyCap.Render("[Esc]") + " " + th.Styles.KeyDesc.Render("Cancel"))

	return th.Styles.ModalBox.Width(boxW).Render(b.String())
}

func renderIdentityModal(snap dashboardSnapshot, width, height int, th *theme.Theme) string {
	boxW := minInt(82, maxInt(48, width-4))
	innerW := boxW - 6

	kv := func(label, val string) string {
		lbl := th.Styles.Label.Render(fmt.Sprintf("%-14s", label+":"))
		return TruncateStyled(lbl+" "+th.Styles.ValuePrimary.Render(TruncateCell(val, maxInt(12, innerW-16))), innerW)
	}

	var b strings.Builder
	title := "NETWORK, ACCESS POINT & ROUTER IDENTITY"
	if snap.PrivacyMode {
		title += " [PRIVACY]"
	}
	b.WriteString(th.Styles.Wordmark.Render(TruncateCell(title, innerW)) + "\n")

	if snap.Current == nil {
		b.WriteString("\n" + th.Styles.ValueMuted.Render("Waiting for first measurement sample...") + "\n")
	} else {
		s := snap.Current
		w := s.Wireless
		p := s.Perf

		b.WriteString("\n" + th.Styles.SectionTitle.Render("WI-FI & ACCESS POINT") + "\n")
		b.WriteString(kv("SSID", formatIdentityMetric(w.SSID, "Unknown")) + "\n")
		b.WriteString(kv("Security", formatIdentityMetric(w.Security, "Unknown")) + "\n")
		b.WriteString(kv("Standard", formatIdentityMetric(w.Standard, "Unknown")) + "\n")
		b.WriteString(kv("Band / Ch", formatBandChanWidth(w, th)) + "\n")
		b.WriteString(kv("Link Rate", formatLinkRates(w, th)) + "\n")
		b.WriteString(kv("AP BSSID", formatIdentityMetric(w.BSSID, "Unknown")) + "\n")
		b.WriteString(kv("AP Alias", formatIdentityMetric(w.APAlias, "(none - press A to assign)")) + "\n")
		b.WriteString(kv("AP Maker", formatIdentityMetric(w.BSSIDVendor, "Unknown")) + "\n")
		if w.ChannelCongestion.Status.IsAvailable() && w.ChannelCongestion.Value != "" {
			b.WriteString(kv("Congestion", formatIdentityMetric(w.ChannelCongestion, "Unknown")) + "\n")
		}

		b.WriteString("\n" + th.Styles.SectionTitle.Render("ROUTER & DEFAULT GATEWAY") + "\n")
		ifStr := formatIdentityMetric(p.ActiveInterface, s.InterfaceName)
		if p.InterfaceType != "" {
			ifStr += " (" + p.InterfaceType + ")"
		}
		b.WriteString(kv("Interface", ifStr) + "\n")
		b.WriteString(kv("Gateway IP", formatIdentityMetric(p.GatewayIP, "Unknown")) + "\n")
		b.WriteString(kv("Gateway MAC", formatIdentityMetric(p.GatewayMAC, "Unknown")) + "\n")
		b.WriteString(kv("Router Alias", formatIdentityMetric(p.RouterAlias, "(none - press A to assign)")) + "\n")
		b.WriteString(kv("Router Maker", formatIdentityMetric(p.RouterVendor, "Unknown")) + "\n")
		b.WriteString(kv("Router Model", formatIdentityMetric(p.RouterModel, "Unknown")) + "\n")

		if height >= 26 {
			b.WriteString("\n" + th.Styles.SectionTitle.Render("TOPOLOGY & PRIVACY") + "\n")
			topo := p.TopologyNote
			if topo == "" {
				topo = "Unknown"
			}
			b.WriteString(kv("Topology", topo) + "\n")
			privLive := "Local network names visible [press S to mask]"
			if snap.PrivacyMode {
				privLive = "PRIVACY MODE ON (screen-share safe pseudonyms)"
			}
			b.WriteString(kv("Live Display", privLive) + "\n")
			recPriv := "Redacted/pseudonymized in SQLite & exports"
			if snap.RawStored {
				recPriv = "Raw identifiers saved (--raw-identifiers active)"
			}
			b.WriteString(kv("Saved Data", recPriv) + "\n")
		}
	}

	b.WriteString("\n" + th.Styles.KeyCap.Render("[I / Esc]") + " " + th.Styles.KeyDesc.Render("Close") + "  " +
		th.Styles.KeyCap.Render("[S]") + " " + th.Styles.KeyDesc.Render("Privacy") + "  " +
		th.Styles.KeyCap.Render("[A]") + " " + th.Styles.KeyDesc.Render("Assign Alias"))
	return th.Styles.ModalBox.Width(boxW).Render(b.String())
}

func renderDistributionModal(snap dashboardSnapshot, width, height int, th *theme.Theme) string {
	boxW := minInt(84, maxInt(48, width-4))
	innerW := boxW - 6

	sum := statistics.Summarize(ComputeLiveSessionData(snap, network.SessionConfig{}, network.CapabilityReport{}))
	var b strings.Builder
	b.WriteString(th.Styles.Wordmark.Render("SIGNAL DISTRIBUTION & SURVEY SUMMARY") + "\n")

	if sum.SampleCount == 0 {
		b.WriteString("\n" + th.Styles.ValueMuted.Render("Waiting for telemetry samples...") + "\n")
	} else {
		b.WriteString("\n" + th.Styles.SectionTitle.Render("RSSI QUALITY DISTRIBUTION") + "\n")
		if sum.SignalDist.TotalOK == 0 {
			b.WriteString(th.Styles.ValueMuted.Render("  No wireless RSSI samples available (wired or restricted).") + "\n")
		} else {
			barW := minInt(22, maxInt(10, innerW-36))
			renderDistRow := func(label string, cnt int, pct float64, st lipgloss.Style) string {
				filled := int((pct / 100.0) * float64(barW))
				if filled > barW {
					filled = barW
				}
				bar := strings.Repeat(th.Glyphs.BarFull, filled) + strings.Repeat(th.Glyphs.BarEmpty, barW-filled)
				return TruncateStyled(fmt.Sprintf("  %-18s ", label)+st.Render(bar)+fmt.Sprintf(" %5.1f%% (%d)", pct, cnt), innerW)
			}
			b.WriteString(renderDistRow("Good (>= -60 dBm)", sum.SignalDist.GoodCount, sum.SignalDist.GoodPct, th.Styles.Healthy) + "\n")
			b.WriteString(renderDistRow("Fair (-61..-72)", sum.SignalDist.FairCount, sum.SignalDist.FairPct, th.Styles.Warning) + "\n")
			b.WriteString(renderDistRow("Weak (< -72 dBm)", sum.SignalDist.WeakCount, sum.SignalDist.WeakPct, th.Styles.Critical) + "\n")
		}

		if len(sum.Locations) > 0 {
			b.WriteString("\n" + th.Styles.SectionTitle.Render("LOCATION COVERAGE & HEALTH") + "\n")
			b.WriteString(th.Styles.Label.Render(fmt.Sprintf("  %-14s %-5s %-9s %-9s %-7s %s", "LOCATION", "N", "AVG RSSI", "EXT P95", "LOSS", "STATUS")) + "\n")
			maxLocs := minInt(5, len(sum.Locations))
			for i := 0; i < maxLocs; i++ {
				loc := sum.Locations[i]
				rssi := "N/A"
				if loc.RSSI.Count > 0 {
					rssi = fmt.Sprintf("%.0f dBm", loc.RSSI.Mean)
				}
				ext := "N/A"
				if loc.ExternalRTT.Count > 0 {
					ext = fmt.Sprintf("%.1f ms", loc.ExternalRTT.P95)
				}
				loss := "N/A"
				if loc.ExternalLoss.HasData {
					loss = fmt.Sprintf("%.1f%%", loc.ExternalLoss.LossPct)
				}
				st := loc.HealthStatus
				if st == "" {
					st = "healthy"
				}
				row := fmt.Sprintf("  %-14s %-5d %-9s %-9s %-7s %s",
					TruncateCell(loc.Label, 14), loc.SampleCount, rssi, ext, loss, st)
				b.WriteString(TruncateCell(row, innerW) + "\n")
			}
		}

		if height >= 26 && len(sum.Correlations) > 0 {
			b.WriteString("\n" + th.Styles.SectionTitle.Render("CROSS-METRIC CORRELATIONS") + "\n")
			for _, c := range sum.Correlations {
				b.WriteString(TruncateCell("  "+c.Pair+": "+c.Summary, innerW) + "\n")
			}
		}
	}

	b.WriteString("\n" + th.Styles.KeyCap.Render("[D / Esc]") + " " + th.Styles.KeyDesc.Render("Close"))
	return th.Styles.ModalBox.Width(boxW).Render(b.String())
}

func formatIdentityMetric(m network.StringMetric, fallback string) string {
	switch m.Status {
	case network.StatusOK:
		if strings.TrimSpace(m.Value) == "" {
			return fallback
		}
		if m.Source != "" {
			return fmt.Sprintf("%s [%s]", m.Value, m.Source)
		}
		return m.Value
	case network.StatusPermissionDenied:
		if m.Reason != "" {
			return "Permission denied (" + m.Reason + ")"
		}
		return "Permission denied"
	case network.StatusUnsupported:
		if m.Reason != "" {
			return "Unsupported (" + m.Reason + ")"
		}
		return "Unsupported"
	default:
		if m.Reason != "" && fallback == "Unknown" {
			return "Unknown (" + m.Reason + ")"
		}
		return fallback
	}
}

func formatBandChanWidth(w network.WirelessMetrics, th *theme.Theme) string {
	band := formatStringMetric(w.Band, "")
	ch := ""
	if w.Channel.Status.IsAvailable() && w.Channel.Value > 0 {
		ch = fmt.Sprintf("Ch %d", w.Channel.Value)
	}
	wid := ""
	if w.ChannelWidthMHz.Status.IsAvailable() && w.ChannelWidthMHz.Value > 0 {
		wid = fmt.Sprintf("%d MHz", w.ChannelWidthMHz.Value)
	}
	var parts []string
	if band != "" {
		parts = append(parts, band)
	}
	if ch != "" {
		parts = append(parts, ch)
	}
	if wid != "" {
		parts = append(parts, wid)
	}
	if len(parts) == 0 {
		return "Unknown"
	}
	return strings.Join(parts, dotSep(th))
}

func formatLinkRates(w network.WirelessMetrics, th *theme.Theme) string {
	hasTx := w.TxRateMbps.Status.IsAvailable()
	hasRx := w.RxRateMbps.Status.IsAvailable()
	switch {
	case hasTx && hasRx:
		return fmt.Sprintf("TX %.0f Mbps%sRX %.0f Mbps", w.TxRateMbps.Value, dotSep(th), w.RxRateMbps.Value)
	case hasTx:
		return fmt.Sprintf("TX %.0f Mbps", w.TxRateMbps.Value)
	case hasRx:
		return fmt.Sprintf("RX %.0f Mbps", w.RxRateMbps.Value)
	default:
		return "Unknown"
	}
}

func renderHelpModal(bindings []HelpBinding, title string, width int, th *theme.Theme) string {
	boxW := minInt(74, maxInt(44, width-6))
	innerW := boxW - 6

	var b strings.Builder
	b.WriteString(th.Styles.Wordmark.Render(title) + "\n\n")
	for _, kb := range bindings {
		k := fmt.Sprintf("%-18s", kb.Key)
		desc := TruncateCell(kb.Desc, maxInt(16, innerW-20))
		b.WriteString(th.Styles.Secondary.Render(k) + " " + th.Styles.Header.Render(desc) + "\n")
	}
	b.WriteString("\n" + th.Styles.KeyCap.Render("[Esc / ?]") + " " + th.Styles.KeyDesc.Render("Close"))
	return th.Styles.ModalBox.Width(boxW).Render(b.String())
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
