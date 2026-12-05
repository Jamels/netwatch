package report

import (
	"fmt"
	"html"
	"math"
	"strings"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/statistics"
)

const (
	svgW = 920.0
	svgH = 380.0
	padL = 68.0
	padR = 24.0
	padT = 56.0
	padB = 54.0
)

// RenderSignalSVG generates a self-contained cyberpunk-styled SVG chart for wireless RSSI & SNR history.
func RenderSignalSVG(data network.SessionData, sum statistics.SessionSummary) string {
	title := "SIGNAL TELEMETRY — RSSI & SNR HISTORY"
	subtitle := privacy.SanitizeTerminal(data.Session.Name)
	if data.Session.IsDemo {
		subtitle += " [SYNTHETIC DEMO]"
	}

	var b strings.Builder
	writeSVGHeader(&b, title, subtitle)

	if sum.RSSI.Count == 0 {
		writeSVGEmpty(&b, "No wireless RF signal measurements recorded (wired/unavailable session).")
		b.WriteString("</svg>\n")
		return b.String()
	}

	plotW := svgW - padL - padR
	plotH := svgH - padT - padB
	minMs, maxMs := timeExtent(data.Samples, sum.DurationMs)
	yMin, yMax := -100.0, -25.0

	writeSVGLocationBands(&b, data, minMs, maxMs, plotW, plotH)
	writeSVGGrid(&b, minMs, maxMs, yMin, yMax, "dBm", plotW, plotH, 5)

	// Weak signal threshold guide (-72 dBm default)
	weakTh := -72.0
	if data.Config.WeakSignalDBm < 0 {
		weakTh = float64(data.Config.WeakSignalDBm)
	}
	wy := mapY(weakTh, yMin, yMax, plotH)
	b.WriteString(fmt.Sprintf(`<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#FFB020" stroke-width="1" stroke-dasharray="6,4" opacity="0.8"/>`,
		padL, wy, padL+plotW, wy))
	b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" fill="#FFB020" font-size="11" font-family="monospace">Weak threshold (%.0f dBm)</text>`,
		padL+6, wy-5, weakTh))

	// RSSI polyline segments (breaking cleanly on gaps/outages)
	writePolylineSegments(&b, data.Samples, minMs, maxMs, yMin, yMax, plotW, plotH, "#00E5FF", 2.2, func(s network.Sample) (float64, bool) {
		return float64(s.Wireless.RSSI.Value), s.Wireless.RSSI.Status.IsAvailable()
	})

	// Event markers (AP roam & disconnects)
	for _, ev := range data.Events {
		if ev.Type == "ap_roam" || ev.Type == "connection_loss" {
			ex := mapX(ev.ElapsedMs, minMs, maxMs, plotW)
			col := "#FFCC00"
			lbl := "ROAM"
			if ev.Type == "connection_loss" {
				col = "#FF4057"
				lbl = "LOSS"
			}
			b.WriteString(fmt.Sprintf(`<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="1.2" stroke-dasharray="3,3" opacity="0.85"/>`,
				ex, padT, ex, padT+plotH, col))
			b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" fill="%s" font-size="10" font-family="monospace">%s</text>`,
				ex+3, padT+12, col, lbl))
		}
	}

	// Legend
	b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" fill="#00E5FF" font-size="11" font-family="monospace">━━ RSSI (avg %.1f dBm, min %.0f, max %.0f)</text>`,
		padL, svgH-14, sum.RSSI.Mean, sum.RSSI.Min, sum.RSSI.Max))
	b.WriteString("</svg>\n")
	return b.String()
}

// RenderLatencySVG generates a self-contained cyberpunk-styled SVG chart for Gateway & External latency.
func RenderLatencySVG(data network.SessionData, sum statistics.SessionSummary) string {
	title := "LATENCY & LOSS TELEMETRY — GATEWAY & EXTERNAL RTT"
	subtitle := privacy.SanitizeTerminal(data.Session.Name)
	if data.Session.IsDemo {
		subtitle += " [SYNTHETIC DEMO]"
	}

	var b strings.Builder
	writeSVGHeader(&b, title, subtitle)

	if sum.GatewayRTT.Count == 0 && sum.ExternalRTT.Count == 0 {
		writeSVGEmpty(&b, "No gateway or external latency measurements available.")
		b.WriteString("</svg>\n")
		return b.String()
	}

	plotW := svgW - padL - padR
	plotH := svgH - padT - padB
	minMs, maxMs := timeExtent(data.Samples, sum.DurationMs)
	yMax := math.Max(sum.GatewayRTT.Max, sum.ExternalRTT.Max)
	if yMax < 25 {
		yMax = 25
	}
	yMax = math.Ceil(yMax*1.15/10.0) * 10.0

	writeSVGLocationBands(&b, data, minMs, maxMs, plotW, plotH)
	writeSVGGrid(&b, minMs, maxMs, 0, yMax, "ms", plotW, plotH, 5)

	// External RTT primary (#00E5FF) & Gateway RTT secondary (#FFCC00)
	writePolylineSegments(&b, data.Samples, minMs, maxMs, 0, yMax, plotW, plotH, "#00E5FF", 2.0, func(s network.Sample) (float64, bool) {
		return s.Perf.ExternalRTT.Value, s.Perf.ExternalRTT.Status.IsAvailable()
	})
	writePolylineSegments(&b, data.Samples, minMs, maxMs, 0, yMax, plotW, plotH, "#FFCC00", 1.8, func(s network.Sample) (float64, bool) {
		return s.Perf.GatewayRTT.Value, s.Perf.GatewayRTT.Status.IsAvailable()
	})

	// Packet loss indicators along top axis
	for _, s := range data.Samples {
		if s.Perf.ExternalRTT.Status.IsAttemptedFailure() || s.Perf.GatewayRTT.Status.IsAttemptedFailure() {
			x := mapX(s.ElapsedMs, minMs, maxMs, plotW)
			b.WriteString(fmt.Sprintf(`<circle cx="%.1f" cy="%.1f" r="3" fill="#FF4057"/>`, x, padT+6))
		}
	}

	b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" fill="#00E5FF" font-size="11" font-family="monospace">━━ External RTT (P95 %.1f ms)</text>`,
		padL, svgH-14, sum.ExternalRTT.P95))
	b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" fill="#FFCC00" font-size="11" font-family="monospace">━━ Gateway RTT (P95 %.1f ms)</text>`,
		padL+250, svgH-14, sum.GatewayRTT.P95))
	b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" fill="#FF4057" font-size="11" font-family="monospace">● Probe timeout / loss</text>`,
		padL+500, svgH-14))
	b.WriteString("</svg>\n")
	return b.String()
}

func writeSVGHeader(b *strings.Builder, title, subtitle string) {
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f">`+"\n", svgW, svgH, svgW, svgH))
	b.WriteString(fmt.Sprintf(`<rect x="0" y="0" width="%.0f" height="%.0f" fill="#090D12"/>`+"\n", svgW, svgH))
	b.WriteString(fmt.Sprintf(`<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="#111820" stroke="#263440" stroke-width="1"/>`+"\n",
		padL, padT, svgW-padL-padR, svgH-padT-padB))
	b.WriteString(fmt.Sprintf(`<text x="%.1f" y="24" fill="#00E5FF" font-size="13" font-weight="bold" font-family="monospace">%s</text>`+"\n",
		padL, html.EscapeString(title)))
	b.WriteString(fmt.Sprintf(`<text x="%.1f" y="42" fill="#94A3B8" font-size="11" font-family="monospace">%s</text>`+"\n",
		padL, html.EscapeString(subtitle)))
}

func writeSVGEmpty(b *strings.Builder, msg string) {
	b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" text-anchor="middle" fill="#94A3B8" font-size="13" font-family="monospace">%s</text>`+"\n",
		svgW/2, svgH/2, html.EscapeString(msg)))
}

func writeSVGLocationBands(b *strings.Builder, data network.SessionData, minMs, maxMs int64, plotW, plotH float64) {
	for i, m := range data.Markers {
		if m.Removed || m.Label == "" {
			continue
		}
		endMs := maxMs
		if m.ElapsedEndMs != nil && *m.ElapsedEndMs > m.ElapsedStartMs {
			endMs = *m.ElapsedEndMs
		}
		x1 := mapX(m.ElapsedStartMs, minMs, maxMs, plotW)
		x2 := mapX(endMs, minMs, maxMs, plotW)
		if x2 <= x1 {
			continue
		}
		fill := "#16222E"
		if i%2 == 1 {
			fill = "#111820"
		}
		b.WriteString(fmt.Sprintf(`<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s" opacity="0.6"/>`+"\n",
			x1, padT, x2-x1, plotH, fill))
		if x2-x1 > 34 {
			lbl := html.EscapeString(privacy.SanitizeTerminal(m.Label))
			if len(lbl) > 14 {
				lbl = lbl[:14]
			}
			b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" fill="#94A3B8" font-size="10" font-family="monospace">%s</text>`+"\n",
				x1+4, padT+plotH-6, lbl))
		}
	}
}

func writeSVGGrid(b *strings.Builder, minMs, maxMs int64, yMin, yMax float64, unit string, plotW, plotH float64, ticks int) {
	for i := 0; i <= ticks; i++ {
		frac := float64(i) / float64(ticks)
		val := yMin + frac*(yMax-yMin)
		y := mapY(val, yMin, yMax, plotH)
		b.WriteString(fmt.Sprintf(`<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#263440" stroke-width="1"/>`+"\n",
			padL, y, padL+plotW, y))
		b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" text-anchor="end" fill="#94A3B8" font-size="10" font-family="monospace">%.0f %s</text>`+"\n",
			padL-6, y+3, val, html.EscapeString(unit)))
	}
	for i := 0; i <= 4; i++ {
		ms := minMs + int64(float64(maxMs-minMs)*float64(i)/4.0)
		x := mapX(ms, minMs, maxMs, plotW)
		b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" text-anchor="middle" fill="#94A3B8" font-size="10" font-family="monospace">%s</text>`+"\n",
			x, padT+plotH+16, formatMMSS(ms)))
	}
}

func writePolylineSegments(
	b *strings.Builder,
	samples []network.Sample,
	minMs, maxMs int64,
	yMin, yMax, plotW, plotH float64,
	stroke string,
	width float64,
	pick func(network.Sample) (float64, bool),
) {
	var pts []string
	flush := func() {
		if len(pts) == 1 {
			parts := strings.Split(pts[0], ",")
			if len(parts) == 2 {
				b.WriteString(fmt.Sprintf(`<circle cx="%s" cy="%s" r="2.2" fill="%s"/>`+"\n", parts[0], parts[1], stroke))
			}
		} else if len(pts) > 1 {
			b.WriteString(fmt.Sprintf(`<polyline fill="none" stroke="%s" stroke-width="%.1f" points="%s"/>`+"\n",
				stroke, width, strings.Join(pts, " ")))
		}
		pts = nil
	}
	for _, s := range samples {
		v, ok := pick(s)
		if !ok {
			flush()
			continue
		}
		x := mapX(s.ElapsedMs, minMs, maxMs, plotW)
		y := mapY(v, yMin, yMax, plotH)
		pts = append(pts, fmt.Sprintf("%.1f,%.1f", x, y))
	}
	flush()
}

func timeExtent(samples []network.Sample, durMs int64) (int64, int64) {
	if len(samples) == 0 {
		if durMs <= 0 {
			durMs = 1000
		}
		return 0, durMs
	}
	minMs := samples[0].ElapsedMs
	maxMs := samples[len(samples)-1].ElapsedMs
	if durMs > maxMs {
		maxMs = durMs
	}
	if maxMs <= minMs {
		maxMs = minMs + 1000
	}
	return minMs, maxMs
}

func mapX(ms, minMs, maxMs int64, plotW float64) float64 {
	if maxMs <= minMs {
		return padL
	}
	return padL + float64(ms-minMs)/float64(maxMs-minMs)*plotW
}

func mapY(v, yMin, yMax, plotH float64) float64 {
	if yMax <= yMin {
		return padT + plotH
	}
	norm := (v - yMin) / (yMax - yMin)
	if norm < 0 {
		norm = 0
	}
	if norm > 1 {
		norm = 1
	}
	return padT + plotH - norm*plotH
}
