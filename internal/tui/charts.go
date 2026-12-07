package tui

import (
	"fmt"
	"math"
	"strings"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/theme"
)

// TruncateCell sanitizes terminal escape sequences and truncates s to fit within maxWidth cells.
func TruncateCell(s string, maxWidth int) string {
	clean := privacy.SanitizeTerminal(s)
	if maxWidth <= 0 {
		return ""
	}
	if lipgloss.Width(clean) <= maxWidth {
		return clean
	}
	if maxWidth <= 3 {
		return ansi.Truncate(clean, maxWidth, "")
	}
	return ansi.Truncate(clean, maxWidth, "...")
}

// TruncateStyled truncates an already-styled trusted Lip Gloss string cleanly without stripping ANSI styling.
func TruncateStyled(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= maxWidth {
		return s
	}
	return ansi.Truncate(s, maxWidth, "")
}

// RenderSignalMeter renders an RSSI bar meter + explicit status badge (never relying on color alone).
func RenderSignalMeter(rssi int, status network.MetricStatus, barWidth int, th *theme.Theme) string {
	if barWidth < 6 {
		barWidth = 6
	}
	if !status.IsAvailable() {
		empty := strings.Repeat(th.Glyphs.BarEmpty, barWidth)
		tag := "UNAVAIL"
		switch status {
		case network.StatusUnsupported:
			tag = "UNSUP"
		case network.StatusPermissionDenied:
			tag = "NO PERM"
		case network.StatusTimeout:
			tag = "TIMEOUT"
		}
		return th.Styles.ValueMuted.Render(empty) + " " + th.Styles.Warning.Render("["+tag+"]")
	}

	// Map RSSI [-95 .. -35] dBm into [0 .. barWidth]
	norm := float64(rssi-(-95)) / 60.0
	if norm < 0 {
		norm = 0
	}
	if norm > 1 {
		norm = 1
	}
	filled := int(math.Round(norm * float64(barWidth)))
	if filled > barWidth {
		filled = barWidth
	}
	bar := strings.Repeat(th.Glyphs.BarFull, filled) + strings.Repeat(th.Glyphs.BarEmpty, barWidth-filled)

	var st lipgloss.Style
	var label string
	switch {
	case rssi >= -60:
		st = th.Styles.Healthy
		label = "GOOD"
	case rssi >= -72:
		st = th.Styles.Warning
		label = "FAIR"
	default:
		st = th.Styles.Critical
		label = "WEAK"
	}
	return st.Render(bar) + " " + st.Render(label)
}

// RenderSparkline renders a compact single-line telemetry sparkline up to width display cells.
func RenderSparkline(values []float64, valid []bool, width int, th *theme.Theme, accent bool) string {
	if width <= 0 {
		return ""
	}
	n := len(values)
	if n == 0 {
		return th.Styles.ValueMuted.Render(strings.Repeat(th.Glyphs.BarEmpty, minInt(width, 12)))
	}
	start := 0
	if n > width {
		start = n - width
	}
	subVals := values[start:]
	subValid := valid[start:]

	minV, maxV := math.Inf(1), math.Inf(-1)
	anyOK := false
	for i, ok := range subValid {
		if ok {
			anyOK = true
			if subVals[i] < minV {
				minV = subVals[i]
			}
			if subVals[i] > maxV {
				maxV = subVals[i]
			}
		}
	}
	if !anyOK {
		return th.Styles.ValueMuted.Render(strings.Repeat(".", minInt(width, len(subVals))))
	}
	span := maxV - minV
	if span < 1e-6 {
		span = 1
	}

	glyphs := th.Glyphs.Spark
	var b strings.Builder
	for i, v := range subVals {
		if !subValid[i] {
			b.WriteByte(' ')
			continue
		}
		idx := int(math.Round(((v - minV) / span) * float64(len(glyphs)-1)))
		if idx < 0 {
			idx = 0
		}
		if idx >= len(glyphs) {
			idx = len(glyphs) - 1
		}
		b.WriteRune(glyphs[idx])
	}
	if accent {
		return th.Styles.Accent.Render(b.String())
	}
	return th.Styles.Secondary.Render(b.String())
}

// RenderLineChart draws a bounded ASCII/Unicode step-line chart of exact width x height cells.
func RenderLineChart(
	title string,
	windowLabel string,
	series []float64,
	valid []bool,
	yMin, yMax float64,
	autoScale bool,
	unit string,
	width, height int,
	th *theme.Theme,
) string {
	if width < 24 {
		width = 24
	}
	if height < 4 {
		height = 4
	}

	headerLeft := th.Styles.SectionTitle.Render(TruncateCell(title, width-14))
	headerRight := th.Styles.ValueMuted.Render(TruncateCell(windowLabel, 14))
	gap := width - lipgloss.Width(headerLeft) - lipgloss.Width(headerRight)
	if gap < 1 {
		gap = 1
	}
	header := headerLeft + strings.Repeat(" ", gap) + headerRight

	plotRows := height - 2 // 1 header + 1 bottom x-axis line
	if plotRows < 2 {
		plotRows = 2
	}

	const labelW = 6 // e.g. "-40 ┤ " -> 6 chars
	plotW := width - labelW
	if plotW < 8 {
		plotW = 8
	}

	// Resample latest up to plotW points
	n := len(series)
	cols := minInt(plotW, n)
	colVals := make([]float64, plotW)
	colOK := make([]bool, plotW)
	if cols > 0 {
		start := n - cols
		offset := plotW - cols
		for i := 0; i < cols; i++ {
			colVals[offset+i] = series[start+i]
			colOK[offset+i] = valid[start+i]
		}
	}

	anyOK := false
	minSeen, maxSeen := math.Inf(1), math.Inf(-1)
	for i, ok := range colOK {
		if ok {
			anyOK = true
			if colVals[i] < minSeen {
				minSeen = colVals[i]
			}
			if colVals[i] > maxSeen {
				maxSeen = colVals[i]
			}
		}
	}

	if autoScale && anyOK {
		yMin = 0
		yMax = maxSeen * 1.15
		if yMax < 10 {
			yMax = 10
		}
	}
	if yMax <= yMin {
		yMax = yMin + 1
	}

	grid := make([][]rune, plotRows)
	for r := 0; r < plotRows; r++ {
		grid[r] = make([]rune, plotW)
		for c := 0; c < plotW; c++ {
			grid[r][c] = ' '
		}
	}

	if !anyOK {
		msg := "Waiting for measurements (or metric unavailable)"
		msg = TruncateCell(msg, plotW-2)
		mid := plotRows / 2
		startC := (plotW - len([]rune(msg))) / 2
		if startC < 0 {
			startC = 0
		}
		for i, ch := range []rune(msg) {
			if startC+i < plotW {
				grid[mid][startC+i] = ch
			}
		}
	} else {
		rowOf := func(v float64) int {
			norm := (v - yMin) / (yMax - yMin)
			if norm < 0 {
				norm = 0
			}
			if norm > 1 {
				norm = 1
			}
			r := int(math.Round((1.0 - norm) * float64(plotRows-1)))
			if r < 0 {
				r = 0
			}
			if r >= plotRows {
				r = plotRows - 1
			}
			return r
		}

		prevR := -1
		for c := 0; c < plotW; c++ {
			if !colOK[c] {
				prevR = -1
				continue
			}
			r := rowOf(colVals[c])
			if prevR == -1 || prevR == r {
				grid[r][c] = th.Glyphs.PlotHoriz
			} else if r < prevR {
				// Signal rising (row index decreasing)
				grid[prevR][c] = th.Glyphs.PlotBR
				for rr := r + 1; rr < prevR; rr++ {
					grid[rr][c] = th.Glyphs.PlotVert
				}
				grid[r][c] = th.Glyphs.PlotTL
			} else {
				// Signal falling (row index increasing)
				grid[prevR][c] = th.Glyphs.PlotTR
				for rr := prevR + 1; rr < r; rr++ {
					grid[rr][c] = th.Glyphs.PlotVert
				}
				grid[r][c] = th.Glyphs.PlotBL
			}
			prevR = r
		}
	}

	var lines []string
	lines = append(lines, header)
	for r := 0; r < plotRows; r++ {
		var yLab string
		switch r {
		case 0:
			yLab = fmt.Sprintf("%4.0f%c", yMax, th.Glyphs.AxisTee)
		case plotRows - 1:
			yLab = fmt.Sprintf("%4.0f%c", yMin, th.Glyphs.AxisTee)
		case plotRows / 2:
			yLab = fmt.Sprintf("%4.0f%c", (yMin+yMax)/2, th.Glyphs.AxisTee)
		default:
			yLab = "    " + string(th.Glyphs.PlotVert)
		}
		if len(yLab) < labelW {
			yLab += strings.Repeat(" ", labelW-len(yLab))
		}
		rowStr := string(grid[r])
		if anyOK {
			rowStr = th.Styles.Accent.Render(rowStr)
		} else {
			rowStr = th.Styles.ValueMuted.Render(rowStr)
		}
		lines = append(lines, th.Styles.ValueMuted.Render(yLab)+rowStr)
	}
	axis := "    " + string(th.Glyphs.AxisCorner) + strings.Repeat(string(th.Glyphs.PlotHoriz), plotW)
	if unit != "" && plotW > len(unit)+2 {
		axis = "    " + string(th.Glyphs.AxisCorner) + strings.Repeat(string(th.Glyphs.PlotHoriz), plotW-len(unit)-1) + " " + unit
	}
	lines = append(lines, th.Styles.ValueMuted.Render(ansi.Truncate(axis, width, "")))
	return strings.Join(lines, "\n")
}

// ClampFrame enforces strict terminal width and height bounds on rendered view text.
func ClampFrame(content string, width, height int, th *theme.Theme) string {
	if th != nil && th.NoColor {
		content = th.Downsample(content)
	}
	lines := strings.Split(content, "\n")
	if height > 0 && len(lines) > height {
		lines = lines[:height]
	}
	for i, line := range lines {
		if width > 0 && lipgloss.Width(line) > width {
			lines[i] = ansi.Truncate(line, width, "")
		}
	}
	return strings.Join(lines, "\n")
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// WrapText sanitizes terminal escape sequences and wraps text cleanly at word boundaries to fit maxWidth display cells.
func WrapText(s string, width int) []string {
	clean := privacy.SanitizeTerminal(s)
	if width <= 0 {
		return nil
	}
	if clean == "" {
		return []string{""}
	}
	words := strings.Fields(clean)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	cur := ""
	for _, w := range words {
		if lipgloss.Width(w) > width {
			if cur != "" {
				lines = append(lines, cur)
				cur = ""
			}
			for lipgloss.Width(w) > width {
				chunk := ansi.Truncate(w, width, "")
				if chunk == "" {
					break
				}
				lines = append(lines, chunk)
				w = strings.TrimPrefix(w, chunk)
			}
			cur = w
			continue
		}
		if cur == "" {
			cur = w
			continue
		}
		candidate := cur + " " + w
		if lipgloss.Width(candidate) <= width {
			cur = candidate
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func formatHumanDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	sec := int(d.Round(time.Second).Seconds())
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	min := sec / 60
	remSec := sec % 60
	if min < 60 {
		if remSec == 0 {
			return fmt.Sprintf("%dm", min)
		}
		return fmt.Sprintf("%dm %ds", min, remSec)
	}
	hr := min / 60
	remMin := min % 60
	return fmt.Sprintf("%dh %02dm", hr, remMin)
}

func formatKeyHint(key, desc string, th *theme.Theme) string {
	if desc == "" {
		return th.Styles.KeyCap.Render(key)
	}
	return th.Styles.KeyCap.Render(key) + " " + th.Styles.KeyDesc.Render(desc)
}

func formatKeyHints(hints []HelpBinding, th *theme.Theme) string {
	parts := make([]string, 0, len(hints))
	for _, h := range hints {
		parts = append(parts, formatKeyHint(h.Key, h.Desc, th))
	}
	return strings.Join(parts, "  ")
}

func uiDot(th *theme.Theme) string {
	if th != nil && th.Glyphs.ASCII {
		return " | "
	}
	return " · "
}

func uiBullet(th *theme.Theme) string {
	if th != nil && th.Glyphs.ASCII {
		return "*"
	}
	return "•"
}

func uiUpDown(th *theme.Theme) string {
	if th != nil && th.Glyphs.ASCII {
		return "Up/Down"
	}
	return "↑/↓"
}

func uiLeftRight(th *theme.Theme) string {
	if th != nil && th.Glyphs.ASCII {
		return "<-/->"
	}
	return "←/→"
}

func uiArrow(th *theme.Theme) string {
	if th != nil && th.Glyphs.ASCII {
		return "->"
	}
	return "→"
}

func formatFilteringStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none_observed":
		return "None detected"
	case "suspected":
		return "Suspected"
	case "unknown", "":
		return "Unknown"
	default:
		return privacy.SanitizeTerminal(raw)
	}
}

func formatExposurePosture(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "open_with_metadata_exposure":
		return "Open (standard metadata visible)"
	case "restricted":
		return "Restrictions detected"
	case "intermediary_detected":
		return "Proxy or TLS intermediary indicators"
	case "captive_portal":
		return "Captive portal detected"
	case "unknown", "":
		return "Unknown"
	default:
		return privacy.SanitizeTerminal(raw)
	}
}

func formatProtocolStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "reachable":
		return "Reachable"
	case "timeout", "blocked_or_timeout":
		return "Timed out"
	case "refused":
		return "Refused"
	case "error":
		return "Error"
	case "unknown", "":
		return "Unknown"
	default:
		return privacy.SanitizeTerminal(raw)
	}
}

func formatHealthStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "healthy", "":
		return "Healthy"
	case "degraded":
		return "Degraded"
	case "weak_coverage":
		return "Weak coverage"
	case "unstable":
		return "Unstable"
	default:
		return privacy.SanitizeTerminal(raw)
	}
}

