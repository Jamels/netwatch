package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/viewport"
	"charm.land/lipgloss/v2"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/statistics"
	"github.com/Jamels/netwatch/internal/theme"
)

type focusPanel int

const (
	focusTelemetry focusPanel = iota
	focusEvents
	focusLocations
)

type chartSeries int

const (
	seriesRSSI chartSeries = iota
	seriesExtRTT
	seriesGWRTT
	seriesLoss
)

func (c chartSeries) Title() string {
	switch c {
	case seriesExtRTT:
		return "EXTERNAL LATENCY TELEMETRY (ms)"
	case seriesGWRTT:
		return "GATEWAY LATENCY TELEMETRY (ms)"
	case seriesLoss:
		return "PROBE LOSS / TIMEOUTS (%)"
	default:
		return "SIGNAL TELEMETRY (RSSI dBm)"
	}
}

type dashboardSnapshot struct {
	Mode          network.SessionMode
	SessionID     string
	SessionName   string
	IsDemo        bool
	PrivacyMode   bool
	RawStored     bool
	Recording     bool
	Paused        bool
	Elapsed       time.Duration
	MarkerLabel   string
	Current       *network.Sample
	Samples       []network.Sample
	Events        []network.Event
	Locations     []string
	Focus         focusPanel
	ActiveSeries  chartSeries
	StatusNotice  string
	WarningNotice string
}

func dotSep(th *theme.Theme) string {
	if th != nil && th.Glyphs.ASCII {
		return " | "
	}
	return " · "
}

func renderDashboardView(snap dashboardSnapshot, evVP viewport.Model, width, height int, th *theme.Theme) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	if width < 72 || height < 20 {
		msg := fmt.Sprintf("NETWATCH\nTerminal too small (%dx%d).\nResize to at least 80x24.", width, height)
		box := th.Styles.ModalBox.Width(minInt(width-2, 44)).Render(msg)
		placed := lipgloss.Place(width, height, lipgloss.Center, lipgloss.Center, box)
		return ClampFrame(placed, width, height, th)
	}

	header := renderHeader(snap, width, th)
	footer := renderFooter(snap, width, th)
	footerH := 2 // sep + 1 line
	headerH := 2
	bodyH := height - headerH - footerH
	if bodyH < 10 {
		bodyH = 10
	}

	var body string
	switch {
	case width >= 120 && height >= 36:
		body = renderWideBody(snap, evVP, width, bodyH, th)
	case width >= 100 && height >= 28:
		body = renderMediumBody(snap, evVP, width, bodyH, th)
	default:
		body = renderCompactBody(snap, width, bodyH, th)
	}

	full := header + "\n" + body + "\n" + footer
	return ClampFrame(full, width, height, th)
}

func renderHeader(snap dashboardSnapshot, width int, th *theme.Theme) string {
	wordmark := th.Styles.Wordmark.Render("NETWATCH")
	modeLabel := th.Styles.HeaderMode.Render(strings.ToUpper(string(snap.Mode)))
	badges := ""
	if snap.IsDemo {
		badges += " " + th.Styles.DemoBadge.Render("[SYNTHETIC DEMO]")
	}
	if snap.PrivacyMode {
		badges += " " + th.Styles.Warning.Render("[PRIVACY]")
	}

	var statusBadge string
	elapsedStr := formatElapsedHHMMSS(snap.Elapsed)
	switch {
	case snap.Paused:
		statusBadge = th.Styles.PauseBadge.Render(th.Glyphs.PauseMark + " " + elapsedStr)
	case snap.Recording:
		statusBadge = th.Styles.RecBadge.Render(th.Glyphs.RecDot + " " + elapsedStr)
	default:
		statusBadge = th.Styles.Healthy.Render("LIVE " + elapsedStr)
	}

	sessStr := TruncateCell(snap.SessionName, 18)
	if sessStr == "" {
		sessStr = TruncateCell(snap.SessionID, 18)
	}
	left1 := wordmark + "  " + modeLabel
	if sessStr != "" {
		left1 += "  " + th.Styles.ValueMuted.Render(sessStr)
	}
	left1 += badges
	line1 := joinLeftRight(left1, statusBadge, width)

	connSummary := "Discovering network..."
	conn := "UNKNOWN"
	if snap.Current != nil {
		s := snap.Current
		conn = strings.ToUpper(string(s.Connectivity))
		connSummary = formatHeaderConnectionSummary(s, snap.PrivacyMode, th)
	}

	loc := snap.MarkerLabel
	if loc == "" {
		loc = "(unmarked)"
	}
	right2 := th.Styles.Header.Render(TruncateCell("LOC:"+loc, 18)) + "  " + formatConnBadge(conn, th)
	availLeft := maxInt(16, width-lipgloss.Width(right2)-2)
	left2 := TruncateStyled(connSummary, availLeft)
	line2 := joinLeftRight(left2, right2, width)

	return line1 + "\n" + line2
}

func formatHeaderConnectionSummary(s *network.Sample, privacyMode bool, th *theme.Theme) string {
	iface := formatStringMetric(s.Perf.ActiveInterface, s.InterfaceName)
	if iface == "" {
		iface = "-"
	}
	sep := dotSep(th)
	routerPart := formatHeaderRouterSummary(s.Perf, privacyMode)

	if s.Perf.IsVPN {
		if s.Wireless.Associated {
			ssid := formatHeaderSSID(s.Wireless)
			return th.Styles.ValuePrimary.Render("VPN:"+iface) +
				th.Styles.ValueMuted.Render(" over ") +
				th.Styles.Secondary.Render(ssid) +
				th.Styles.ValueMuted.Render(sep+"RTR ") +
				th.Styles.Header.Render(routerPart)
		}
		return th.Styles.ValuePrimary.Render("VPN:"+iface) +
			th.Styles.ValueMuted.Render(sep+"RTR ") +
			th.Styles.Header.Render(routerPart)
	}
	if !s.Wireless.Associated {
		return th.Styles.ValuePrimary.Render("WIRED "+iface) +
			th.Styles.ValueMuted.Render(sep+"RTR ") +
			th.Styles.Header.Render(routerPart)
	}
	ssid := formatHeaderSSID(s.Wireless)
	sec := formatStringMetric(s.Wireless.Security, "")
	netLabel := ssid
	if sec != "" && sec != "Unknown" {
		netLabel = ssid + " [" + sec + "]"
	}
	return th.Styles.ValuePrimary.Render("SSID "+netLabel) +
		th.Styles.ValueMuted.Render(sep+"RTR ") +
		th.Styles.Header.Render(routerPart)
}

func formatHeaderRouterSummary(p network.PerfMetrics, privacyMode bool) string {
	gwIP := formatStringMetric(p.GatewayIP, "Unknown")
	if !privacyMode && p.RouterAlias.Status.IsAvailable() && p.RouterAlias.Value != "" {
		return privacy.SanitizeTerminal(p.RouterAlias.Value) + " (" + gwIP + ")"
	}
	if p.RouterModel.Status.IsAvailable() && p.RouterModel.Value != "" {
		if p.RouterVendor.Status.IsAvailable() && p.RouterVendor.Value != "" && p.RouterVendor.Value != "Unknown" {
			return privacy.SanitizeTerminal(p.RouterVendor.Value+" "+p.RouterModel.Value) + " (" + gwIP + ")"
		}
		return privacy.SanitizeTerminal(p.RouterModel.Value) + " (" + gwIP + ")"
	}
	if p.RouterVendor.Status.IsAvailable() && p.RouterVendor.Value != "" && p.RouterVendor.Value != "Unknown" {
		return privacy.SanitizeTerminal(p.RouterVendor.Value) + " (" + gwIP + ")"
	}
	return gwIP
}

func formatHeaderSSID(w network.WirelessMetrics) string {
	switch w.SSID.Status {
	case network.StatusOK:
		if w.SSID.Value != "" {
			return privacy.SanitizeTerminal(w.SSID.Value)
		}
	case network.StatusPermissionDenied:
		return "SSID restricted"
	}
	if w.BSSID.Status.IsAvailable() && w.BSSID.Value != "" {
		return privacy.SanitizeTerminal(w.BSSID.Value)
	}
	return "Wi-Fi"
}

func renderCompactBody(snap dashboardSnapshot, width, bodyH int, th *theme.Theme) string {
	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, width))
	colW := (width - 2) / 2
	rightColW := width - colW - 2

	var idLine1, idLine2, rssiLine, extLine, lossLine, gwLine, secLine string
	if snap.Current == nil {
		idLine1 = th.Styles.Label.Render("NET ") + th.Styles.ValueMuted.Render("initializing...")
		idLine2 = th.Styles.Label.Render("GW  ") + th.Styles.ValueMuted.Render("waiting...")
		rssiLine = th.Styles.Label.Render("RF SIGNAL: ") + th.Styles.ValueMuted.Render("initializing...")
		extLine = th.Styles.Label.Render("EXT RTT: ") + th.Styles.ValueMuted.Render("waiting...")
		lossLine = th.Styles.Label.Render("PKT LOSS: ") + th.Styles.ValueMuted.Render("N/A")
		gwLine = th.Styles.Label.Render("GW RTT: ") + th.Styles.ValueMuted.Render("waiting...")
		secLine = th.Styles.ValueMuted.Render("STD: -   BAND: -   CH: -   LINK: -   DNS: -")
	} else {
		s := snap.Current
		ssid := formatCompactSSID(s)
		sec := formatStringMetric(s.Wireless.Security, "Unknown")
		apDisp := formatAPCompact(s.Wireless, snap.PrivacyMode)
		apMaker := formatShortVendor(s.Wireless.BSSIDVendor)

		idLeft1 := th.Styles.Label.Render("NET ") + th.Styles.ValuePrimary.Render(TruncateCell(fmt.Sprintf("%s [%s]", ssid, sec), maxInt(8, colW-4)))
		idRight1 := th.Styles.Label.Render("AP ") + th.Styles.Secondary.Render(TruncateCell(fmt.Sprintf("%s (%s)", apDisp, apMaker), maxInt(8, rightColW-3)))
		idLine1 = padRight(idLeft1, colW) + "  " + TruncateStyled(idRight1, rightColW)

		gwDisp := formatRouterCompact(s.Perf, snap.PrivacyMode)
		ifaceDisp := formatInterfaceWithType(s)
		idLeft2 := th.Styles.Label.Render("GW ") + th.Styles.ValuePrimary.Render(TruncateCell(gwDisp, maxInt(8, colW-3)))
		idRight2 := th.Styles.Label.Render("IF ") + th.Styles.Header.Render(TruncateCell(ifaceDisp, maxInt(8, rightColW-3)))
		idLine2 = padRight(idLeft2, colW) + "  " + TruncateStyled(idRight2, rightColW)

		rssiVal := formatRSSIText(s.Wireless.RSSI)
		rssiLine = TruncateStyled(th.Styles.Label.Render("RF ")+th.Styles.ValuePrimary.Render(rssiVal)+" "+RenderSignalMeter(s.Wireless.RSSI.Value, s.Wireless.RSSI.Status, 8, th), colW)
		extVal := formatFloatMetric(s.Perf.ExternalRTT, "%.1f ms")
		extVals, extOK := extractExtSeries(snap.Samples, 14)
		extLine = TruncateStyled(th.Styles.Label.Render("EXT ")+th.Styles.ValuePrimary.Render(extVal)+" "+RenderSparkline(extVals, extOK, 12, th, true), rightColW)

		gwVal := formatFloatMetric(s.Perf.GatewayRTT, "%.1f ms")
		gwLine = TruncateStyled(th.Styles.Label.Render("GW  ")+th.Styles.ValuePrimary.Render(gwVal), rightColW)
		lossLine = TruncateStyled(th.Styles.Label.Render("LOSS ")+formatLossText(snap.Samples, th), colW)
		secLine = th.Styles.ValueMuted.Render(TruncateCell(formatSecondaryLine(s, th), width))
	}

	row1 := padRight(rssiLine, colW) + "  " + extLine
	row2 := padRight(lossLine, colW) + "  " + gwLine

	// 7 fixed rows before chart: sep + idLine1 + idLine2 + row1 + row2 + secLine + sep
	remain := bodyH - 7
	chartH := maxInt(4, (remain*55)/100)
	if chartH > 10 {
		chartH = 10
	}
	evRows := remain - chartH - 1 // -1 for EVENT LOG header
	if evRows < 2 {
		evRows = 2
		chartH = maxInt(4, remain-evRows-1)
	}

	chart := renderSelectedChart(snap, width, chartH, th)
	evBlock := renderCompactEventList(snap.Events, snap.PrivacyMode, width, evRows, th)

	return strings.Join([]string{sep, idLine1, idLine2, row1, row2, secLine, sep, chart, evBlock}, "\n")
}

func renderMediumBody(snap dashboardSnapshot, evVP viewport.Model, width, bodyH int, th *theme.Theme) string {
	idCard := renderNetworkIdentityCard(snap, width, th)
	idH := lipgloss.Height(idCard)

	cardW := (width - 2) / 2
	rightCardW := width - cardW - 2
	leftCard := renderSignalCard(snap, cardW, th)
	rightCard := renderLatencyCard(snap, rightCardW, th)
	midRow := lipgloss.JoinHorizontal(lipgloss.Top, leftCard, "  ", rightCard)
	midH := lipgloss.Height(midRow)

	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, width))

	remain := bodyH - idH - midH - 1
	chartH := maxInt(5, (remain*54)/100)
	if chartH > 11 {
		chartH = 11
	}
	evH := maxInt(4, remain-chartH)

	chart := renderSelectedChart(snap, width, chartH, th)
	evPanel := renderEventsPanel(snap.Events, snap.PrivacyMode, evVP, width, evH, snap.Focus == focusEvents, th)

	return strings.Join([]string{idCard, midRow, sep, chart, evPanel}, "\n")
}

func renderWideBody(snap dashboardSnapshot, evVP viewport.Model, width, bodyH int, th *theme.Theme) string {
	// Top row: 2 side-by-side identity cards (Access Point & Wi-Fi / Router & Gateway)
	idLeftW := (width - 2) / 2
	idRightW := width - idLeftW - 2
	apCard := renderWiFiAPCard(snap, idLeftW, th)
	gwCard := renderRouterGatewayCard(snap, idRightW, th)
	idRow := lipgloss.JoinHorizontal(lipgloss.Top, apCard, "  ", gwCard)
	idH := lipgloss.Height(idRow)

	// Middle row: 3 cards (Signal, Latency, Locations)
	sigW := width / 3
	latW := width / 3
	locW := width - sigW - latW - 4
	sigCard := renderSignalCard(snap, sigW, th)
	latCard := renderLatencyCard(snap, latW, th)
	locCard := renderLocationsCard(snap, locW, th)
	topRow := lipgloss.JoinHorizontal(lipgloss.Top, sigCard, "  ", latCard, "  ", locCard)
	topH := lipgloss.Height(topRow)

	topoStr := "Topology: waiting for network identification..."
	if snap.Current != nil && snap.Current.Perf.TopologyNote != "" {
		topoStr = "Topology: " + snap.Current.Perf.TopologyNote
	}
	topoLine := TruncateStyled(th.Styles.Label.Render("TOPOLOGY ")+th.Styles.ValueMuted.Render(TruncateCell(strings.TrimPrefix(topoStr, "Topology: "), maxInt(10, width-10))), width)

	remain := bodyH - idH - topH - 1
	chartH := maxInt(7, (remain*52)/100)
	if chartH > 14 {
		chartH = 14
	}
	evH := maxInt(5, remain-chartH)

	// Dual side-by-side telemetry charts
	leftChartW := (width - 2) / 2
	rightChartW := width - leftChartW - 2
	sigChart := renderSeriesChart(snap, seriesRSSI, leftChartW, chartH, th)
	latChart := renderSeriesChart(snap, seriesExtRTT, rightChartW, chartH, th)
	chartsRow := lipgloss.JoinHorizontal(lipgloss.Top, sigChart, "  ", latChart)

	evPanel := renderEventsPanel(snap.Events, snap.PrivacyMode, evVP, width, evH, snap.Focus == focusEvents, th)

	return strings.Join([]string{idRow, topRow, topoLine, chartsRow, evPanel}, "\n")
}

func renderNetworkIdentityCard(snap dashboardSnapshot, width int, th *theme.Theme) string {
	innerW := maxInt(24, width-4)
	sep := dotSep(th)

	var lines []string
	if snap.Current == nil {
		lines = append(lines, th.Styles.SectionTitle.Render("NETWORK & TOPOLOGY"))
		lines = append(lines, th.Styles.ValueMuted.Render("Discovering SSID, access point, default gateway, and router metadata..."))
		lines = append(lines, "")
		lines = append(lines, "")
		return th.Styles.Panel.Width(width).Render(strings.Join(lines, "\n"))
	}

	s := snap.Current
	w := s.Wireless
	p := s.Perf

	topoBadge := topologyBadge(s, th)
	titleLine := joinLeftRight(th.Styles.SectionTitle.Render("NETWORK & TOPOLOGY"), topoBadge, innerW)
	lines = append(lines, titleLine)

	// Row 1: Network SSID + Security + Standard | Band / Channel / Link rate
	netVal := formatCompactSSID(s)
	secVal := formatStringMetric(w.Security, "Unknown")
	stdVal := formatShortStandard(w.Standard)
	left1 := th.Styles.Label.Render("NET ") + th.Styles.ValuePrimary.Render(TruncateCell(fmt.Sprintf("%s (%s%s%s)", netVal, secVal, sep, stdVal), maxInt(16, (innerW*55)/100)))
	bandCh := formatShortBandChan(w)
	txStr := formatFloatMetric(w.TxRateMbps, "%.0f Mbps")
	right1 := th.Styles.Label.Render("LINK ") + th.Styles.Header.Render(TruncateCell(bandCh+sep+txStr, maxInt(12, innerW/3)))
	lines = append(lines, joinLeftRight(left1, right1, innerW))

	// Row 2: AP BSSID/Alias + Maker [source] | Interface (type)
	apStr := formatAPWithAlias(w, snap.PrivacyMode, th)
	apMaker := formatVendorWithSource(w.BSSIDVendor)
	left2 := th.Styles.Label.Render("AP  ") + th.Styles.Secondary.Render(TruncateCell(apStr+sep+apMaker, maxInt(16, (innerW*60)/100)))
	right2 := th.Styles.Label.Render("IF ") + th.Styles.ValuePrimary.Render(TruncateCell(formatInterfaceWithType(s), maxInt(10, innerW/3)))
	lines = append(lines, joinLeftRight(left2, right2, innerW))

	// Row 3: Gateway IP + MAC/Alias | Router Maker + Model [source]
	gwStr := formatGatewayIPAndMAC(p, snap.PrivacyMode, th)
	routerStr := formatRouterMakerAndModel(p)
	left3 := th.Styles.Label.Render("GW  ") + th.Styles.ValuePrimary.Render(TruncateCell(gwStr, maxInt(16, innerW/2-4)))
	right3 := th.Styles.Label.Render("ROUTER ") + th.Styles.Header.Render(TruncateCell(routerStr, maxInt(14, innerW/2-6)))
	lines = append(lines, joinLeftRight(left3, right3, innerW))

	return th.Styles.Panel.Width(width).Render(strings.Join(lines, "\n"))
}

func renderWiFiAPCard(snap dashboardSnapshot, width int, th *theme.Theme) string {
	innerW := maxInt(20, width-4)
	sep := dotSep(th)

	var lines []string
	if snap.Current == nil {
		lines = append(lines, th.Styles.SectionTitle.Render("ACCESS POINT & WI-FI"))
		lines = append(lines, th.Styles.ValueMuted.Render("Initializing wireless telemetry..."))
		lines = append(lines, "", "", "")
		return th.Styles.Panel.Width(width).Render(strings.Join(lines, "\n"))
	}

	s := snap.Current
	w := s.Wireless
	secVal := formatStringMetric(w.Security, "Unknown")
	secBadge := th.Styles.Secondary.Render("[" + TruncateCell(secVal, 22) + "]")
	lines = append(lines, joinLeftRight(th.Styles.SectionTitle.Render("ACCESS POINT & WI-FI"), secBadge, innerW))

	ssidVal := formatCompactSSID(s)
	if !s.Wireless.Associated && s.Perf.InterfaceType == "ethernet" {
		ssidVal = "N/A (Wired Ethernet)"
	}
	lines = append(lines, TruncateStyled(th.Styles.Label.Render("SSID  ")+th.Styles.ValuePrimary.Render(TruncateCell(ssidVal, maxInt(8, innerW-6))), innerW))

	apDisp := formatAPWithAlias(w, snap.PrivacyMode, th)
	lines = append(lines, TruncateStyled(th.Styles.Label.Render("AP    ")+th.Styles.Secondary.Render(TruncateCell(apDisp, maxInt(8, innerW-6))), innerW))

	apMaker := formatVendorWithSource(w.BSSIDVendor)
	lines = append(lines, TruncateStyled(th.Styles.Label.Render("MAKER ")+th.Styles.Header.Render(TruncateCell(apMaker, maxInt(8, innerW-6))), innerW))

	linkParts := []string{
		formatShortBandChan(w),
		formatShortStandard(w.Standard),
		formatFloatMetric(w.TxRateMbps, "%.0f Mbps"),
	}
	lines = append(lines, TruncateStyled(th.Styles.Label.Render("LINK  ")+th.Styles.ValueMuted.Render(TruncateCell(strings.Join(linkParts, sep), maxInt(8, innerW-6))), innerW))

	return th.Styles.Panel.Width(width).Render(strings.Join(lines, "\n"))
}

func renderRouterGatewayCard(snap dashboardSnapshot, width int, th *theme.Theme) string {
	innerW := maxInt(20, width-4)

	var lines []string
	if snap.Current == nil {
		lines = append(lines, th.Styles.SectionTitle.Render("ROUTER & GATEWAY"))
		lines = append(lines, th.Styles.ValueMuted.Render("Resolving default gateway & router..."))
		lines = append(lines, "", "", "")
		return th.Styles.Panel.Width(width).Render(strings.Join(lines, "\n"))
	}

	s := snap.Current
	p := s.Perf
	ifLabel := formatInterfaceWithType(s)
	lines = append(lines, joinLeftRight(th.Styles.SectionTitle.Render("ROUTER & GATEWAY"), th.Styles.ValueMuted.Render(TruncateCell(ifLabel, maxInt(8, innerW-20))), innerW))

	gwIP := formatStringMetric(p.GatewayIP, "Unknown")
	if !snap.PrivacyMode && p.RouterAlias.Status.IsAvailable() && p.RouterAlias.Value != "" {
		gwIP = p.RouterAlias.Value + " (" + gwIP + ")"
	}
	lines = append(lines, TruncateStyled(th.Styles.Label.Render("GW IP ")+th.Styles.ValuePrimary.Render(TruncateCell(gwIP, maxInt(8, innerW-6))), innerW))

	gwMAC := formatStringMetric(p.GatewayMAC, "Unknown")
	if p.GatewayMAC.Status == network.StatusUnsupported {
		gwMAC = "N/A (VPN tunnel)"
	}
	lines = append(lines, TruncateStyled(th.Styles.Label.Render("MAC   ")+th.Styles.Header.Render(TruncateCell(gwMAC, maxInt(8, innerW-6))), innerW))

	rMaker := formatVendorWithSource(p.RouterVendor)
	lines = append(lines, TruncateStyled(th.Styles.Label.Render("MAKER ")+th.Styles.Header.Render(TruncateCell(rMaker, maxInt(8, innerW-6))), innerW))

	rModel := formatVendorWithSource(p.RouterModel)
	if !p.RouterModel.Status.IsAvailable() {
		rModel = "Unknown"
		if p.IsVPN {
			rModel = "N/A (VPN endpoint)"
		} else if strings.Contains(p.RouterModel.Reason, "disabled") {
			rModel = "Unknown (UPnP off)"
		}
	}
	topoTag := topologyBadge(s, th)
	modelLeft := th.Styles.Label.Render("MODEL ") + th.Styles.ValueMuted.Render(TruncateCell(rModel, maxInt(8, innerW-lipgloss.Width(topoTag)-8)))
	lines = append(lines, joinLeftRight(modelLeft, topoTag, innerW))

	return th.Styles.Panel.Width(width).Render(strings.Join(lines, "\n"))
}

func renderSignalCard(snap dashboardSnapshot, width int, th *theme.Theme) string {
	innerW := maxInt(16, width-4)
	style := th.Styles.Panel
	if snap.Focus == focusTelemetry {
		style = th.Styles.PanelFocused
	}
	var lines []string
	lines = append(lines, th.Styles.SectionTitle.Render("RF SIGNAL"))
	if snap.Current == nil {
		lines = append(lines, th.Styles.ValueMuted.Render("Initializing..."))
		lines = append(lines, th.Styles.ValueMuted.Render("SNR: -   Noise: -"))
		lines = append(lines, "")
	} else {
		w := snap.Current.Wireless
		valStr := formatRSSIText(w.RSSI)
		lines = append(lines, TruncateStyled(th.Styles.ValuePrimary.Render(valStr), innerW))
		lines = append(lines, TruncateStyled(RenderSignalMeter(w.RSSI.Value, w.RSSI.Status, minInt(16, innerW-8), th), innerW))
		snrStr := formatIntMetric(w.SNR, "%d dB")
		noiseStr := formatIntMetric(w.NoiseFloor, "%d dBm")
		lines = append(lines, TruncateCell(fmt.Sprintf("SNR: %s  Noise: %s", snrStr, noiseStr), innerW))
	}
	return style.Width(width).Render(strings.Join(lines, "\n"))
}

func renderLatencyCard(snap dashboardSnapshot, width int, th *theme.Theme) string {
	innerW := maxInt(16, width-4)
	var lines []string
	lines = append(lines, th.Styles.SectionTitle.Render("LATENCY & LOSS"))
	if snap.Current == nil {
		lines = append(lines, th.Styles.ValueMuted.Render("Waiting for probes..."))
		lines = append(lines, "")
		lines = append(lines, "")
	} else {
		p := snap.Current.Perf
		extVals, extOK := extractExtSeries(snap.Samples, minInt(18, innerW/2))
		extLine := fmt.Sprintf("EXT %s  %s", formatFloatMetric(p.ExternalRTT, "%.1f ms"), RenderSparkline(extVals, extOK, 12, th, true))
		gwLine := fmt.Sprintf("GW  %s", formatFloatMetric(p.GatewayRTT, "%.1f ms"))
		dnsStr := formatFloatMetric(p.DNSRTT, "%.1f ms")
		lossLine := "LOSS " + formatLossText(snap.Samples, th) + "  DNS " + dnsStr
		lines = append(lines, TruncateStyled(extLine, innerW))
		lines = append(lines, TruncateStyled(gwLine, innerW))
		lines = append(lines, TruncateStyled(lossLine, innerW))
	}
	return th.Styles.Panel.Width(width).Render(strings.Join(lines, "\n"))
}

func renderLocationsCard(snap dashboardSnapshot, width int, th *theme.Theme) string {
	innerW := maxInt(16, width-4)
	style := th.Styles.Panel
	if snap.Focus == focusLocations {
		style = th.Styles.PanelFocused
	}
	var lines []string
	lines = append(lines, th.Styles.SectionTitle.Render("LOCATIONS"))
	cur := snap.MarkerLabel
	if cur == "" {
		if th.Glyphs.ASCII {
			cur = "(unmarked - press M)"
		} else {
			cur = "(unmarked — press M)"
		}
	}
	lines = append(lines, TruncateStyled(th.Styles.Secondary.Render("Active: "+TruncateCell(cur, maxInt(4, innerW-8))), innerW))
	if len(snap.Locations) == 0 {
		lines = append(lines, th.Styles.ValueMuted.Render("No room markers yet"))
		lines = append(lines, "")
	} else {
		shown := 0
		for i := len(snap.Locations) - 1; i >= 0 && shown < 2; i-- {
			lines = append(lines, TruncateCell(th.Glyphs.Bullet+" "+snap.Locations[i], innerW))
			shown++
		}
		for shown < 2 {
			lines = append(lines, "")
			shown++
		}
	}
	return style.Width(width).Render(strings.Join(lines, "\n"))
}

func renderSelectedChart(snap dashboardSnapshot, width, height int, th *theme.Theme) string {
	return renderSeriesChart(snap, snap.ActiveSeries, width, height, th)
}

func renderSeriesChart(snap dashboardSnapshot, series chartSeries, width, height int, th *theme.Theme) string {
	n := len(snap.Samples)
	vals := make([]float64, n)
	valid := make([]bool, n)
	windowLbl := fmt.Sprintf("%d SAMPLES", n)

	switch series {
	case seriesExtRTT:
		for i, s := range snap.Samples {
			vals[i] = s.Perf.ExternalRTT.Value
			valid[i] = s.Perf.ExternalRTT.Status.IsAvailable()
		}
		return RenderLineChart(series.Title(), windowLbl, vals, valid, 0, 100, true, "ms", width, height, th)
	case seriesGWRTT:
		for i, s := range snap.Samples {
			vals[i] = s.Perf.GatewayRTT.Value
			valid[i] = s.Perf.GatewayRTT.Status.IsAvailable()
		}
		return RenderLineChart(series.Title(), windowLbl, vals, valid, 0, 30, true, "ms", width, height, th)
	case seriesLoss:
		// Rolling 10-probe loss %
		const win = 10
		for i := range snap.Samples {
			start := maxInt(0, i-win+1)
			att, lost := 0, 0
			for j := start; j <= i; j++ {
				m := snap.Samples[j].Perf.ExternalRTT
				if m.Status == network.StatusOK {
					att++
				} else if m.Status.IsAttemptedFailure() {
					att++
					lost++
				}
			}
			if att > 0 {
				vals[i] = 100.0 * float64(lost) / float64(att)
				valid[i] = true
			}
		}
		return RenderLineChart(series.Title(), windowLbl, vals, valid, 0, 100, false, "%", width, height, th)
	default:
		for i, s := range snap.Samples {
			vals[i] = float64(s.Wireless.RSSI.Value)
			valid[i] = s.Wireless.RSSI.Status.IsAvailable()
		}
		return RenderLineChart(series.Title(), windowLbl, vals, valid, -90, -35, false, "dBm", width, height, th)
	}
}

func renderCompactEventList(events []network.Event, privacyMode bool, width, rows int, th *theme.Theme) string {
	var lines []string
	lines = append(lines, th.Styles.SectionTitle.Render("EVENT LOG"))
	if len(events) == 0 {
		lines = append(lines, th.Styles.ValueMuted.Render("No events recorded yet."))
		for len(lines) < rows+1 {
			lines = append(lines, "")
		}
		return strings.Join(lines, "\n")
	}
	count := 0
	for i := len(events) - 1; i >= 0 && count < rows; i-- {
		lines = append(lines, formatEventRow(events[i], privacyMode, width, th))
		count++
	}
	for len(lines) < rows+1 {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

func renderEventsPanel(events []network.Event, privacyMode bool, evVP viewport.Model, width, height int, focused bool, th *theme.Theme) string {
	style := th.Styles.Panel
	if focused {
		style = th.Styles.PanelFocused
	}
	innerW := maxInt(20, width-4)
	title := th.Styles.SectionTitle.Render(fmt.Sprintf("EVENT LOG (%d)", len(events)))
	evVP.SetWidth(innerW)
	evVP.SetHeight(maxInt(2, height-3))
	if len(events) == 0 {
		evVP.SetContent(th.Styles.ValueMuted.Render("No events recorded yet."))
	} else {
		var rows []string
		for i := len(events) - 1; i >= 0; i-- {
			rows = append(rows, formatEventRow(events[i], privacyMode, innerW, th))
		}
		evVP.SetContentLines(rows)
	}
	content := title + "\n" + evVP.View()
	return style.Width(width).Render(content)
}

func formatEventRow(ev network.Event, privacyMode bool, width int, th *theme.Theme) string {
	mmss := fmt.Sprintf("%02d:%02d", ev.ElapsedMs/60000, (ev.ElapsedMs/1000)%60)
	sev := fmt.Sprintf("%-4s", string(ev.Severity))
	var sevStyled string
	switch ev.Severity {
	case network.SeverityCrit:
		sevStyled = th.Styles.Critical.Render(sev)
	case network.SeverityWarn:
		sevStyled = th.Styles.Warning.Render(sev)
	case network.SeverityRoam:
		sevStyled = th.Styles.Secondary.Render(sev)
	case network.SeverityInit:
		sevStyled = th.Styles.Accent.Render(sev)
	default:
		sevStyled = th.Styles.Healthy.Render(sev)
	}
	rawMsg := ev.Message
	if !privacyMode && ev.LiveMessage != "" {
		rawMsg = ev.LiveMessage
	}
	msg := TruncateCell(rawMsg, maxInt(10, width-12))
	return th.Styles.ValueMuted.Render(mmss) + " " + sevStyled + " " + th.Styles.Header.Render(msg)
}

func renderFooter(snap dashboardSnapshot, width int, th *theme.Theme) string {
	sep := th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.Separator, width))
	arrowHint := "[←/→]"
	if th.Glyphs.ASCII {
		arrowHint = "[<-/->]"
	}
	var keys string
	if width < 96 {
		keys = th.Styles.KeyCap.Render("[M]") + th.Styles.KeyDesc.Render("Loc ") +
			th.Styles.KeyCap.Render("[R]") + th.Styles.KeyDesc.Render("Rec ") +
			th.Styles.KeyCap.Render("[P]") + th.Styles.KeyDesc.Render("Pse ") +
			th.Styles.KeyCap.Render("[S]") + th.Styles.KeyDesc.Render("Prv ") +
			th.Styles.KeyCap.Render("[I]") + th.Styles.KeyDesc.Render("ID ") +
			th.Styles.KeyCap.Render("[A]") + th.Styles.KeyDesc.Render("Als ") +
			th.Styles.KeyCap.Render("[E]") + th.Styles.KeyDesc.Render("Exp ") +
			th.Styles.KeyCap.Render(arrowHint) + th.Styles.KeyDesc.Render(" ") +
			th.Styles.KeyCap.Render("[?]") + th.Styles.KeyDesc.Render(" ") +
			th.Styles.KeyCap.Render("[Q]")
	} else {
		keys = th.Styles.KeyCap.Render("[M]") + th.Styles.KeyDesc.Render("Mark ") +
			th.Styles.KeyCap.Render("[R]") + th.Styles.KeyDesc.Render("Rec ") +
			th.Styles.KeyCap.Render("[P]") + th.Styles.KeyDesc.Render("Pause ") +
			th.Styles.KeyCap.Render("[S]") + th.Styles.KeyDesc.Render("Priv ") +
			th.Styles.KeyCap.Render("[I]") + th.Styles.KeyDesc.Render("Info ") +
			th.Styles.KeyCap.Render("[A]") + th.Styles.KeyDesc.Render("Alias ") +
			th.Styles.KeyCap.Render("[E]") + th.Styles.KeyDesc.Render("Exp ") +
			th.Styles.KeyCap.Render(arrowHint) + th.Styles.KeyDesc.Render("Chart ") +
			th.Styles.KeyCap.Render("[?]") + th.Styles.KeyDesc.Render("Help ") +
			th.Styles.KeyCap.Render("[Q]") + th.Styles.KeyDesc.Render("Quit")
	}

	right := ""
	maxRight := maxInt(10, width/4)
	if snap.WarningNotice != "" {
		right = th.Styles.Warning.Render(TruncateCell(snap.WarningNotice, maxRight))
	} else if snap.StatusNotice != "" {
		right = th.Styles.Accent.Render(TruncateCell(snap.StatusNotice, maxRight))
	}
	line := joinLeftRight(keys, right, width)
	return sep + "\n" + line
}

func formatCompactSSID(s *network.Sample) string {
	switch s.Wireless.SSID.Status {
	case network.StatusOK:
		if s.Wireless.SSID.Value != "" {
			return s.Wireless.SSID.Value
		}
	case network.StatusPermissionDenied:
		return "Restricted (macOS Location)"
	case network.StatusUnsupported:
		if s.Perf.InterfaceType == "ethernet" {
			return "N/A (Ethernet)"
		}
		return "Unsupported"
	}
	if !s.Wireless.Associated {
		return "Not associated"
	}
	return "Unknown"
}

func formatAPCompact(w network.WirelessMetrics, privacyMode bool) string {
	if !privacyMode && w.APAlias.Status.IsAvailable() && w.APAlias.Value != "" {
		return w.APAlias.Value
	}
	switch w.BSSID.Status {
	case network.StatusOK:
		if w.BSSID.Value != "" {
			return w.BSSID.Value
		}
	case network.StatusPermissionDenied:
		return "Restricted"
	case network.StatusUnsupported:
		return "Wired"
	}
	return "Unknown"
}

func formatAPWithAlias(w network.WirelessMetrics, privacyMode bool, th *theme.Theme) string {
	if w.BSSID.Status == network.StatusPermissionDenied {
		return "Restricted (Location Services)"
	}
	if w.BSSID.Status == network.StatusUnsupported {
		return "N/A (wired/non-Wi-Fi)"
	}
	bssid := formatStringMetric(w.BSSID, "Unknown")
	if !privacyMode && w.APAlias.Status.IsAvailable() && w.APAlias.Value != "" {
		return fmt.Sprintf("%s (%s)", w.APAlias.Value, bssid)
	}
	return bssid
}

func formatRouterCompact(p network.PerfMetrics, privacyMode bool) string {
	gwIP := formatStringMetric(p.GatewayIP, "Unknown")
	if !privacyMode && p.RouterAlias.Status.IsAvailable() && p.RouterAlias.Value != "" {
		return p.RouterAlias.Value + " [" + gwIP + "]"
	}
	if p.RouterModel.Status.IsAvailable() && p.RouterModel.Value != "" {
		return gwIP + " [" + p.RouterModel.Value + "]"
	}
	if p.RouterVendor.Status.IsAvailable() && p.RouterVendor.Value != "" {
		return gwIP + " [" + p.RouterVendor.Value + "]"
	}
	return gwIP
}

func formatGatewayIPAndMAC(p network.PerfMetrics, privacyMode bool, th *theme.Theme) string {
	gwIP := formatStringMetric(p.GatewayIP, "Unknown")
	if !privacyMode && p.RouterAlias.Status.IsAvailable() && p.RouterAlias.Value != "" {
		gwIP = p.RouterAlias.Value + " (" + gwIP + ")"
	}
	if p.GatewayMAC.Status.IsAvailable() && p.GatewayMAC.Value != "" {
		return gwIP + dotSep(th) + p.GatewayMAC.Value
	}
	return gwIP
}

func formatRouterMakerAndModel(p network.PerfMetrics) string {
	maker := "Unknown"
	src := ""
	if p.RouterVendor.Status.IsAvailable() && p.RouterVendor.Value != "" {
		maker = p.RouterVendor.Value
		src = p.RouterVendor.Source
	}
	if p.RouterModel.Status.IsAvailable() && p.RouterModel.Value != "" {
		mSrc := p.RouterModel.Source
		if maker == "Unknown" {
			return fmt.Sprintf("%s [%s]", p.RouterModel.Value, mSrc)
		}
		if mSrc != "" {
			return fmt.Sprintf("%s / %s [%s]", maker, p.RouterModel.Value, mSrc)
		}
		return maker + " / " + p.RouterModel.Value
	}
	if src != "" {
		return fmt.Sprintf("%s [%s]", maker, src)
	}
	return "Unknown"
}

func formatShortVendor(m network.StringMetric) string {
	if !m.Status.IsAvailable() || m.Value == "" {
		if m.Status == network.StatusPermissionDenied {
			return "Restricted"
		}
		return "Unknown"
	}
	return m.Value
}

func formatVendorWithSource(m network.StringMetric) string {
	if !m.Status.IsAvailable() || m.Value == "" {
		if m.Status == network.StatusPermissionDenied {
			return "Restricted"
		}
		return "Unknown"
	}
	if m.Source != "" {
		return fmt.Sprintf("%s [%s]", m.Value, m.Source)
	}
	return m.Value
}

func formatInterfaceWithType(s *network.Sample) string {
	iface := formatStringMetric(s.Perf.ActiveInterface, s.InterfaceName)
	if iface == "" {
		return "Unknown"
	}
	if s.Perf.InterfaceType != "" {
		return fmt.Sprintf("%s (%s)", iface, s.Perf.InterfaceType)
	}
	return iface
}

func formatShortStandard(m network.StringMetric) string {
	if !m.Status.IsAvailable() || m.Value == "" {
		return "Unknown"
	}
	return m.Value
}

func formatShortBandChan(w network.WirelessMetrics) string {
	band := formatStringMetric(w.Band, "")
	ch := ""
	if w.Channel.Status.IsAvailable() && w.Channel.Value > 0 {
		if w.ChannelWidthMHz.Status.IsAvailable() && w.ChannelWidthMHz.Value > 0 {
			ch = fmt.Sprintf("Ch %d (%dMHz)", w.Channel.Value, w.ChannelWidthMHz.Value)
		} else {
			ch = fmt.Sprintf("Ch %d", w.Channel.Value)
		}
	}
	switch {
	case band != "" && ch != "":
		return band + " " + ch
	case band != "":
		return band
	case ch != "":
		return ch
	default:
		return "Unknown"
	}
}

func topologyBadge(s *network.Sample, th *theme.Theme) string {
	if s.Perf.IsVPN {
		if s.Wireless.Associated {
			return th.Styles.Warning.Render("[VPN OVER WI-FI]")
		}
		return th.Styles.Warning.Render("[VPN TUNNEL]")
	}
	if !s.Wireless.Associated && s.Perf.InterfaceType == "ethernet" {
		return th.Styles.Accent.Render("[ETHERNET]")
	}
	if s.Wireless.Associated && s.Wireless.BSSID.Status.IsAvailable() && s.Perf.GatewayMAC.Status.IsAvailable() {
		if strings.EqualFold(s.Wireless.BSSID.Value, s.Perf.GatewayMAC.Value) {
			return th.Styles.Healthy.Render("[INTEGRATED AP/GW]")
		}
		return th.Styles.Secondary.Render("[SEPARATE AP/GW]")
	}
	return th.Styles.ValueMuted.Render("[WI-FI]")
}

func formatSecondaryLine(s *network.Sample, th *theme.Theme) string {
	std := formatShortStandard(s.Wireless.Standard)
	band := formatStringMetric(s.Wireless.Band, "-")
	ch := formatIntMetric(s.Wireless.Channel, "%d")
	tx := formatFloatMetric(s.Wireless.TxRateMbps, "%.0f Mbps")
	snr := formatIntMetric(s.Wireless.SNR, "%d dB")
	dns := formatFloatMetric(s.Perf.DNSRTT, "%.1f ms")
	return fmt.Sprintf("STD:%s  BAND:%s  CH:%s  LINK:%s  SNR:%s  DNS:%s", std, band, ch, tx, snr, dns)
}

func formatRSSIText(m network.IntMetric) string {
	if m.Status.IsAvailable() {
		return fmt.Sprintf("%d dBm", m.Value)
	}
	if m.Status == network.StatusUnsupported {
		return "N/A (wired/unsupported)"
	}
	if m.Status == network.StatusPermissionDenied {
		return "N/A (permission denied)"
	}
	return "N/A (" + string(m.Status) + ")"
}

func formatIntMetric(m network.IntMetric, layout string) string {
	if !m.Status.IsAvailable() {
		return "N/A"
	}
	return fmt.Sprintf(layout, m.Value)
}

func formatFloatMetric(m network.FloatMetric, layout string) string {
	if !m.Status.IsAvailable() {
		if m.Status == network.StatusTimeout {
			return "TIMEOUT"
		}
		if m.Status == network.StatusPermissionDenied {
			return "NO PERM"
		}
		return "N/A"
	}
	return fmt.Sprintf(layout, m.Value)
}

func formatStringMetric(m network.StringMetric, fallback string) string {
	if !m.Status.IsAvailable() || m.Value == "" {
		return fallback
	}
	return privacy.SanitizeTerminal(m.Value)
}

func formatLossText(samples []network.Sample, th *theme.Theme) string {
	var att, lost int
	start := maxInt(0, len(samples)-60)
	for _, s := range samples[start:] {
		m := s.Perf.ExternalRTT
		if m.Status == network.StatusOK {
			att++
		} else if m.Status.IsAttemptedFailure() {
			att++
			lost++
		}
	}
	if att == 0 {
		for _, s := range samples[start:] {
			m := s.Perf.GatewayRTT
			if m.Status == network.StatusOK {
				att++
			} else if m.Status.IsAttemptedFailure() {
				att++
				lost++
			}
		}
	}
	if att == 0 {
		return th.Styles.ValueMuted.Render("N/A")
	}
	pct := 100.0 * float64(lost) / float64(att)
	txt := fmt.Sprintf("%.1f%% (%d/%d)", pct, lost, att)
	switch {
	case pct >= 10:
		return th.Styles.Critical.Render(txt)
	case pct >= 2:
		return th.Styles.Warning.Render(txt)
	default:
		return th.Styles.Healthy.Render(txt)
	}
}

func formatConnBadge(conn string, th *theme.Theme) string {
	switch conn {
	case "ONLINE":
		return th.Styles.Healthy.Render("[ONLINE]")
	case "DEGRADED":
		return th.Styles.Warning.Render("[DEGRADED]")
	case "LOCAL_ONLY":
		return th.Styles.Warning.Render("[LOCAL ONLY]")
	case "OFFLINE":
		return th.Styles.Critical.Render("[OFFLINE]")
	default:
		return th.Styles.ValueMuted.Render("[" + conn + "]")
	}
}

func extractExtSeries(samples []network.Sample, limit int) ([]float64, []bool) {
	if len(samples) == 0 {
		return nil, nil
	}
	start := maxInt(0, len(samples)-limit)
	sub := samples[start:]
	vals := make([]float64, len(sub))
	ok := make([]bool, len(sub))
	for i, s := range sub {
		vals[i] = s.Perf.ExternalRTT.Value
		ok[i] = s.Perf.ExternalRTT.Status.IsAvailable()
	}
	return vals, ok
}

func joinLeftRight(left, right string, width int) string {
	lw := lipgloss.Width(left)
	rw := lipgloss.Width(right)
	if lw+rw+1 >= width {
		availLeft := maxInt(1, width-rw-1)
		return TruncateStyled(left, availLeft) + " " + right
	}
	return left + strings.Repeat(" ", width-lw-rw) + right
}

func padRight(s string, width int) string {
	w := lipgloss.Width(s)
	if w >= width {
		return TruncateStyled(s, width)
	}
	return s + strings.Repeat(" ", width-w)
}

func formatElapsedHHMMSS(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	sec := int(d.Seconds())
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

// ComputeLiveSessionData builds a SessionData snapshot from live dashboard samples/events for on-demand export.
func ComputeLiveSessionData(snap dashboardSnapshot, cfg network.SessionConfig, caps network.CapabilityReport) network.SessionData {
	started := time.Now()
	if len(snap.Samples) > 0 {
		started = snap.Samples[0].Timestamp
	}
	return network.SessionData{
		Session: network.Session{
			ID:             snap.SessionID,
			Name:           snap.SessionName,
			Mode:           snap.Mode,
			Status:         network.SessionCompleted,
			IsDemo:         snap.IsDemo,
			RawIdentifiers: snap.RawStored,
			StartedAt:      started,
			DurationMs:     snap.Elapsed.Milliseconds(),
			SampleCount:    int64(len(snap.Samples)),
		},
		Config:       cfg,
		Capabilities: caps,
		Samples:      snap.Samples,
		Events:       snap.Events,
	}
}

var _ = statistics.Summarize
