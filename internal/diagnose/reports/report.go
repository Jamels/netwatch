package reports

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
)

func MarkdownText(s string) string {
	s = diagnostics.Clean(s, 8192)
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\`+"\x60"+`*_{}[]()<>#+-.!|&:~`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func Badge(s diagnostics.Session) string {
	if s.Partial {
		return "PARTIAL"
	}
	return "COMPLETE"
}

func Elapsed(p diagnostics.Probe) string {
	if p.Elapsed == nil {
		return "—"
	}
	if *p.Elapsed < time.Millisecond {
		return "<1 ms"
	}
	if *p.Elapsed < time.Second {
		return fmt.Sprintf("%d ms", p.Elapsed.Milliseconds())
	}
	return fmt.Sprintf("%.2f s", p.Elapsed.Seconds())
}

func Value(p diagnostics.Probe) string {
	if p.Outcome != "" {
		return p.Outcome
	}
	if p.HTTPStatus != 0 {
		return fmt.Sprintf("%s %d", p.Status, p.HTTPStatus)
	}
	return string(p.Status)
}

func TLSNegotiation(p diagnostics.Probe) (version, alpn string, show bool) {
	if p.TLSVersion == "" && p.ALPN == "" && p.Trust == "" && (p.Stage != "TLS" || p.Status == diagnostics.Skipped) {
		return "", "", false
	}
	version, alpn = p.TLSVersion, p.ALPN
	if version == "" || version == "0x0000" {
		version = "unavailable"
	}
	if alpn == "" {
		alpn = "not negotiated"
	}
	return version, alpn, true
}

func Write(w io.Writer, s diagnostics.Session, format string, raw bool) error {
	if !raw {
		s = s.Redacted()
	}
	s.ComparableKey = ""
	if format == "json" {
		for i, p := range s.Probes {
			if p.TLSVersion == "0x0000" {
				s.Probes = append([]diagnostics.Probe(nil), s.Probes...)
				for j := i; j < len(s.Probes); j++ {
					if s.Probes[j].TLSVersion == "0x0000" {
						s.Probes[j].TLSVersion = ""
					}
				}
				break
			}
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	}
	if format != "markdown" {
		return fmt.Errorf("format must be markdown or json")
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# TRACR Diagnostic Report")
	if s.Demo {
		fmt.Fprintln(&b, "\n**DEMO — synthetic data; no network measurements.**")
	}
	fmt.Fprintf(&b, "\nSession: %s  \nRecorded: %s  \nStatus: %s  \nPlatform: %s\n", MarkdownText(s.Label), s.Started.UTC().Format(time.RFC3339), Badge(s), MarkdownText(s.Platform))
	if s.FriendlyNetwork != "" {
		fmt.Fprintf(&b, "Network label: %s\n", MarkdownText(s.FriendlyNetwork))
	}
	if n := s.Network; n != nil {
		fmt.Fprintf(&b, "Network: %s; interface: %s; gateway: %s\n", MarkdownText(n.Name), MarkdownText(n.Interface), MarkdownText(n.Gateway))
	}
	fmt.Fprintf(&b, "\n## Scope\n\n%s\n\n", MarkdownText(s.Scope))
	for i, target := range s.Targets {
		route := "not observed"
		if i < len(s.Routes) {
			route = s.Routes[i]
		}
		fmt.Fprintf(&b, "- %s (%s)\n", MarkdownText(target), MarkdownText(route))
	}
	fmt.Fprintf(&b, "\nConfigured stage timeout: %d s.\n", s.TimeoutSeconds)
	if s.Mode == diagnostics.SurveyMode {
		for _, check := range s.SurveyChecks {
			fmt.Fprintf(&b, "- Endpoint %02d: %s\n", check.Endpoint, MarkdownText(check.Test))
		}
		fmt.Fprintf(&b, "\n%s\n", MarkdownText(s.SurveySummary))
	}
	fmt.Fprintln(&b, "\n## Results\n\n| Evidence | Endpoint | Stage | Result | Duration |\n|---:|---:|---|---|---:|")
	for i, p := range s.Probes {
		fmt.Fprintf(&b, "| %d | %d | %s | %s | %s |\n", i+1, p.Endpoint, MarkdownText(p.Stage), Value(p), MarkdownText(Elapsed(p)))
	}
	fmt.Fprintln(&b, "\n## Findings")
	for _, f := range s.Findings {
		fmt.Fprintf(&b, "\n- %s (evidence %d). %s.\n", MarkdownText(f.Summary), f.Probe+1, MarkdownText(f.Confidence))
	}
	if len(s.Findings) == 0 && s.Mode != diagnostics.SurveyMode {
		fmt.Fprintln(&b, "\nNo interpretation was recorded.")
	}
	fmt.Fprintln(&b, "\n## Evidence and measurement limitations")
	for i, p := range s.Probes {
		fmt.Fprintf(&b, "\n%d. **%s** — %s. Source: %s.\n", i+1, MarkdownText(p.Stage), MarkdownText(p.Observation), MarkdownText(p.Source))
		if p.Limitation != "" {
			fmt.Fprintf(&b, "   %s\n", MarkdownText(p.Limitation))
		}
		if p.Interpretation != "" {
			fmt.Fprintf(&b, "   Interpretation: %s\n", MarkdownText(p.Interpretation))
		}
		if p.AltSvcH3 != "" {
			fmt.Fprintf(&b, "   Alt-Svc h3: %s\n", MarkdownText(p.AltSvcH3))
		}
		if p.Detail != "" {
			fmt.Fprintf(&b, "   %s\n", MarkdownText(p.Detail))
		}
		if version, alpn, show := TLSNegotiation(p); show {
			fmt.Fprintf(&b, "   TLS: %s; ALPN: %s", MarkdownText(version), MarkdownText(alpn))
			if p.Trust != "" {
				fmt.Fprintf(&b, "; trust: %s", MarkdownText(p.Trust))
			}
			if p.Hostname != "" {
				fmt.Fprintf(&b, "; hostname: %s", MarkdownText(p.Hostname))
			}
			fmt.Fprintln(&b, ".")
		}
		for j, c := range p.Chain {
			fmt.Fprintf(&b, "   Chain item %d: %s to %s. %s %s %s %s\n", j+1, c.NotBefore.Format(time.RFC3339), c.NotAfter.Format(time.RFC3339), MarkdownText(c.Subject), MarkdownText(c.Issuer), MarkdownText(c.Fingerprint), MarkdownText(strings.Join(c.Names, ", ")))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
