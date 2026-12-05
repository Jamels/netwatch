package report

import (
	"fmt"
	"strings"

	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/transparency"
)

// RenderAuditText formats a network transparency audit for terminal output.
func RenderAuditText(rep transparency.AuditReport) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("NetWatch Network Transparency Audit — %s\n", privacy.SanitizeTerminal(rep.ID)))
	b.WriteString(fmt.Sprintf("Timestamp: %s | Network: %s | Interface: %s | Fingerprint: %s\n\n",
		rep.Timestamp.UTC().Format("2006-01-02 15:04:05Z"),
		privacy.SanitizeTerminal(rep.NetworkLabel),
		privacy.SanitizeTerminal(rep.InterfaceName),
		rep.PolicyFingerprint,
	))

	b.WriteString("Findings (with epistemic evidence levels):\n")
	for _, f := range rep.Findings {
		b.WriteString(fmt.Sprintf("  [%-11s] %s: %s\n",
			strings.ToUpper(string(f.Level)),
			privacy.SanitizeTerminal(f.Title),
			privacy.SanitizeTerminal(f.Detail)))
		if f.Evidence != "" {
			b.WriteString(fmt.Sprintf("                Evidence: %s\n", privacy.SanitizeTerminal(f.Evidence)))
		}
	}
	if rep.Exposure.OverallPosture != "" {
		b.WriteString(fmt.Sprintf("\nPrivacy Exposure Posture: %s [%s]\n",
			privacy.SanitizeTerminal(rep.Exposure.OverallPosture), rep.Exposure.Level))
		b.WriteString(fmt.Sprintf("  Summary:      %s\n", privacy.SanitizeTerminal(rep.Exposure.Summary)))
		b.WriteString(fmt.Sprintf("  DNS:          %s\n", privacy.SanitizeTerminal(rep.Exposure.DNSVisibility)))
		b.WriteString(fmt.Sprintf("  Transport:    %s\n", privacy.SanitizeTerminal(rep.Exposure.TransportVisibility)))
		b.WriteString(fmt.Sprintf("  Intermediary: %s\n", privacy.SanitizeTerminal(rep.Exposure.IntermediaryStatus)))
	}
	b.WriteString("\nApproved Protocol Reachability:\n")
	for _, p := range rep.Protocols {
		b.WriteString(fmt.Sprintf("  %-14s %-18s :%-5d %-10s (%.1f ms) [%s]\n",
			p.Name, p.Target, p.Port, p.Status, p.LatencyMs, p.Level))
	}
	if len(rep.TLS) > 0 {
		b.WriteString("\nTLS Certificate Inspection:\n")
		for _, t := range rep.TLS {
			cipher := ""
			if t.CipherSuite != "" {
				cipher = " (" + t.CipherSuite + ")"
			}
			b.WriteString(fmt.Sprintf("  %-24s verified=%-5v suspect=%-5v [%s] %s%s\n",
				t.Target, t.ChainVerified, t.InterceptionSuspect, t.Level, privacy.SanitizeTerminal(t.Summary), privacy.SanitizeTerminal(cipher)))
		}
	}
	return b.String()
}

// RenderAuditMarkdown formats a network transparency audit as portable Markdown.
func RenderAuditMarkdown(rep transparency.AuditReport) string {
	var b strings.Builder
	b.WriteString("# NetWatch Network Transparency Report\n\n")
	b.WriteString(fmt.Sprintf("- **Audit ID:** `%s`\n", privacy.SanitizeMarkdown(rep.ID)))
	b.WriteString(fmt.Sprintf("- **Timestamp:** %s\n", rep.Timestamp.UTC().Format("2006-01-02T15:04:05Z")))
	b.WriteString(fmt.Sprintf("- **Network:** `%s` (`%s`)\n", privacy.SanitizeMarkdown(rep.NetworkLabel), privacy.SanitizeMarkdown(rep.InterfaceName)))
	b.WriteString(fmt.Sprintf("- **Policy Fingerprint:** `%s`\n", rep.PolicyFingerprint))
	if rep.Exposure.OverallPosture != "" {
		b.WriteString(fmt.Sprintf("- **Exposure Posture:** `%s` (`%s`)\n",
			privacy.SanitizeMarkdown(rep.Exposure.OverallPosture), privacy.SanitizeMarkdown(string(rep.Exposure.Level))))
	}
	b.WriteString("\n")

	if rep.Exposure.OverallPosture != "" {
		b.WriteString("## Privacy Exposure & Operator Visibility\n\n")
		b.WriteString(fmt.Sprintf("- **Summary:** %s\n", privacy.SanitizeMarkdown(rep.Exposure.Summary)))
		b.WriteString(fmt.Sprintf("- **DNS Visibility:** %s\n", privacy.SanitizeMarkdown(rep.Exposure.DNSVisibility)))
		b.WriteString(fmt.Sprintf("- **Transport Visibility:** %s\n", privacy.SanitizeMarkdown(rep.Exposure.TransportVisibility)))
		b.WriteString(fmt.Sprintf("- **Intermediary Status:** %s\n\n", privacy.SanitizeMarkdown(rep.Exposure.IntermediaryStatus)))
	}

	b.WriteString("## Transparency Findings\n\n")
	b.WriteString("| Level | Category | Finding | Detail |\n")
	b.WriteString("|-------|----------|---------|--------|\n")
	for _, f := range rep.Findings {
		b.WriteString(fmt.Sprintf("| `%s` | `%s` | %s | %s |\n",
			privacy.SanitizeMarkdown(string(f.Level)),
			privacy.SanitizeMarkdown(f.Category),
			privacy.SanitizeMarkdown(f.Title),
			privacy.SanitizeMarkdown(f.Detail),
		))
	}
	b.WriteString("\n## Approved Protocol Reachability\n\n")
	b.WriteString("| Protocol | Target | Port | Status | Latency | Evidence |\n")
	b.WriteString("|----------|--------|------|--------|---------|----------|\n")
	for _, p := range rep.Protocols {
		b.WriteString(fmt.Sprintf("| %s | `%s` | %d | `%s` | %.1f ms | `%s` |\n",
			privacy.SanitizeMarkdown(p.Name),
			privacy.SanitizeMarkdown(p.Target),
			p.Port,
			privacy.SanitizeMarkdown(p.Status),
			p.LatencyMs,
			privacy.SanitizeMarkdown(string(p.Level)),
		))
	}
	if len(rep.TLS) > 0 {
		b.WriteString("\n## TLS Certificate Inspection\n\n")
		b.WriteString("| Target | Verified | Suspect Interception | TLS / Cipher | Issuer | Summary |\n")
		b.WriteString("|--------|----------|----------------------|--------------|--------|---------|\n")
		for _, t := range rep.TLS {
			tlsMeta := strings.TrimSpace(t.TLSVersion)
			if t.CipherSuite != "" {
				tlsMeta = strings.TrimSpace(tlsMeta + " / " + t.CipherSuite)
			}
			if tlsMeta == "" {
				tlsMeta = "-"
			}
			b.WriteString(fmt.Sprintf("| `%s` | %v | %v | `%s` | %s | %s |\n",
				privacy.SanitizeMarkdown(t.Target),
				t.ChainVerified,
				t.InterceptionSuspect,
				privacy.SanitizeMarkdown(tlsMeta),
				privacy.SanitizeMarkdown(t.Issuer),
				privacy.SanitizeMarkdown(t.Summary),
			))
		}
	}
	b.WriteString("\n")
	return b.String()
}

// RenderPolicyComparisonMarkdown compares two policy audits across networks or over time.
func RenderPolicyComparisonMarkdown(a, b transparency.AuditReport) string {
	var out strings.Builder
	out.WriteString("# NetWatch Network Policy Comparison\n\n")
	out.WriteString(fmt.Sprintf("- **Baseline Audit (A):** `%s` — `%s` (`%s`, fingerprint `%s`)\n",
		privacy.SanitizeMarkdown(a.ID), privacy.SanitizeMarkdown(a.NetworkLabel), a.Timestamp.UTC().Format("2006-01-02 15:04Z"), a.PolicyFingerprint))
	out.WriteString(fmt.Sprintf("- **Target Audit (B):** `%s` — `%s` (`%s`, fingerprint `%s`)\n\n",
		privacy.SanitizeMarkdown(b.ID), privacy.SanitizeMarkdown(b.NetworkLabel), b.Timestamp.UTC().Format("2006-01-02 15:04Z"), b.PolicyFingerprint))

	out.WriteString("## Policy Differences\n\n")
	for _, d := range transparency.CompareAudits(a, b) {
		out.WriteString("- " + privacy.SanitizeMarkdown(d) + "\n")
	}
	out.WriteString("\n")
	return out.String()
}

// RenderPolicyComparisonText formats policy differences for terminal output.
func RenderPolicyComparisonText(a, b transparency.AuditReport) string {
	var out strings.Builder
	out.WriteString(fmt.Sprintf("NetWatch Policy Comparison: %s (%s) -> %s (%s)\n\n",
		privacy.SanitizeTerminal(a.ID), privacy.SanitizeTerminal(a.NetworkLabel),
		privacy.SanitizeTerminal(b.ID), privacy.SanitizeTerminal(b.NetworkLabel)))
	for _, d := range transparency.CompareAudits(a, b) {
		out.WriteString("  * " + privacy.SanitizeTerminal(d) + "\n")
	}
	return out.String()
}
