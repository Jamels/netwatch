package report

import (
	"fmt"
	"strings"

	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/statistics"
)

// RenderTrendsText formats multi-session historical trends and regression checks for terminal output.
func RenderTrendsText(rep statistics.TrendReport) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("NetWatch Historical Trends (%d session(s))\n\n", rep.SessionCount))
	if rep.SessionCount == 0 {
		b.WriteString("No recorded sessions available.\n")
		return b.String()
	}

	b.WriteString(fmt.Sprintf("%-22s %-16s %-8s %-7s %-10s %-10s %-10s %s\n",
		"SESSION ID", "STARTED", "IFACE", "SAMPLES", "AVG RSSI", "GW P95", "EXT P95", "EXT LOSS"))
	for _, pt := range rep.Points {
		b.WriteString(fmt.Sprintf("%-22s %-16s %-8s %-7d %-10s %-10s %-10s %s\n",
			privacy.SanitizeTerminal(pt.SessionID),
			pt.StartedAt,
			privacy.SanitizeTerminal(pt.InterfaceName),
			pt.SampleCount,
			fmtPtr(pt.AvgRSSIDBm, "%.1f dBm"),
			fmtPtr(pt.GatewayP95Ms, "%.1f ms"),
			fmtPtr(pt.ExternalP95Ms, "%.1f ms"),
			fmtPtr(pt.ExternalLossPct, "%.1f%%"),
		))
	}
	b.WriteString("\n")

	if len(rep.Regressions) > 0 {
		b.WriteString("Regressions Detected:\n")
		for _, r := range rep.Regressions {
			b.WriteString("  ! " + privacy.SanitizeTerminal(r) + "\n")
		}
		b.WriteString("\n")
	}
	if len(rep.Improvements) > 0 {
		b.WriteString("Improvements Detected:\n")
		for _, im := range rep.Improvements {
			b.WriteString("  + " + privacy.SanitizeTerminal(im) + "\n")
		}
		b.WriteString("\n")
	}
	if len(rep.Regressions) == 0 && len(rep.Improvements) == 0 && rep.SessionCount > 1 {
		b.WriteString("Baseline Stability: No major regressions or shifts vs. earlier session median.\n\n")
	}
	if len(rep.ComparabilityNotes) > 0 {
		b.WriteString("Comparability Notes:\n")
		for _, n := range rep.ComparabilityNotes {
			b.WriteString("  * " + privacy.SanitizeTerminal(n) + "\n")
		}
	}
	return b.String()
}

// RenderTrendsMarkdown formats multi-session historical trends as Markdown.
func RenderTrendsMarkdown(rep statistics.TrendReport) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# NetWatch Historical Trends (%d sessions)\n\n", rep.SessionCount))
	if rep.SessionCount == 0 {
		b.WriteString("No recorded sessions available.\n")
		return b.String()
	}
	b.WriteString("| Session ID | Name | Started | Interface | Samples | Avg RSSI | GW P95 | Ext P95 | Ext Loss |\n")
	b.WriteString("|------------|------|---------|-----------|---------|----------|--------|---------|----------|\n")
	for _, pt := range rep.Points {
		b.WriteString(fmt.Sprintf("| `%s` | %s | %s | `%s` | %d | %s | %s | %s | %s |\n",
			privacy.SanitizeMarkdown(pt.SessionID),
			privacy.SanitizeMarkdown(pt.Name),
			pt.StartedAt,
			privacy.SanitizeMarkdown(pt.InterfaceName),
			pt.SampleCount,
			fmtPtr(pt.AvgRSSIDBm, "%.1f dBm"),
			fmtPtr(pt.GatewayP95Ms, "%.1f ms"),
			fmtPtr(pt.ExternalP95Ms, "%.1f ms"),
			fmtPtr(pt.ExternalLossPct, "%.1f%%"),
		))
	}
	b.WriteString("\n")
	if len(rep.Regressions) > 0 {
		b.WriteString("## Regressions\n\n")
		for _, r := range rep.Regressions {
			b.WriteString("- " + privacy.SanitizeMarkdown(r) + "\n")
		}
		b.WriteString("\n")
	}
	if len(rep.Improvements) > 0 {
		b.WriteString("## Improvements\n\n")
		for _, im := range rep.Improvements {
			b.WriteString("- " + privacy.SanitizeMarkdown(im) + "\n")
		}
		b.WriteString("\n")
	}
	if len(rep.ComparabilityNotes) > 0 {
		b.WriteString("## Comparability Notes\n\n")
		for _, n := range rep.ComparabilityNotes {
			b.WriteString("- " + privacy.SanitizeMarkdown(n) + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}
