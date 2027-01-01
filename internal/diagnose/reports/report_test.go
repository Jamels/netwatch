package reports

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
)

func TestDefaultExportsRejectIdentifierAndMarkup(t *testing.T) {
	s := diagnostics.Demo(1)
	s.Demo = false
	s.Label = "private name"
	s.Targets = []string{"https://private.internal"}
	s.ComparableKey = "private-comparison-key"
	s.Network = &diagnostics.NetworkContext{Name: "private ssid", Gateway: "10.10.0.2"}
	s.FriendlyNetwork = "private friendly name"
	s.Probes[0].Detail = "10.10.0.1"
	s.Probes[2].Chain[0].Subject = "private certificate"
	for _, format := range []string{"json", "markdown"} {
		var out bytes.Buffer
		if err := Write(&out, s, format, false); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"private", "10.10.0.1", "10.10.0.2", "service.example", "\x1b"} {
			if strings.Contains(out.String(), secret) {
				t.Errorf("%s leaked %q", format, secret)
			}
		}
		if !strings.Contains(out.String(), "DENIED 403") {
			if format == "markdown" {
				t.Fatal(out.String())
			}
		}
	}
	tainted := "x\x1b[31m<img src=x> ![img](https://test)\n# Title"
	text := MarkdownText(tainted)
	if strings.ContainsAny(text, "\x1b\n") || strings.Contains(text, "<img") && !strings.Contains(text, "\\<img") ||
		!strings.Contains(text, "\\!\\[img\\]") {
		t.Fatal(text)
	}
}

func TestCompareNegotiatedTLSVersion(t *testing.T) {
	a, b := diagnostics.Demo(0), diagnostics.Demo(0)
	a.Probes[2].TLSVersion = "TLS 1.2"
	b.Probes[2].TLSVersion = "TLS 1.3"
	diff := Compare(a, b)
	if len(diff.Changed) != 1 || !strings.Contains(diff.Changed[0].Baseline, "TLS 1.2") ||
		!strings.Contains(diff.Changed[0].Comparison, "TLS 1.3") {
		t.Fatalf("negotiated version change not reported: %+v", diff)
	}
}

func TestReportFailedTLSNegotiation(t *testing.T) {
	s := diagnostics.Session{Probes: []diagnostics.Probe{{Stage: "TLS", Status: diagnostics.Fail, Trust: "failed", TLSVersion: "0x0000"}}}
	var out bytes.Buffer
	if err := Write(&out, s, "markdown", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "TLS: unavailable; ALPN: not negotiated; trust: failed") {
		t.Fatalf("missing unavailable TLS negotiation evidence:\n%s", out.String())
	}
	out.Reset()
	if err := Write(&out, s, "json", false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "tls_version") || strings.Contains(out.String(), "alpn") {
		t.Fatalf("JSON must omit unobserved TLS and ALPN values:\n%s", out.String())
	}
}

func TestCompareTLSIssuerAcrossRoutes(t *testing.T) {
	a := diagnostics.NewSession("before", diagnostics.Plan{Mode: "Inspect certificates"}, make([]byte, 32))
	b := a
	b.ID = "after"
	a.Routes = []string{"Direct (system routing)"}
	b.Routes = []string{"Configured HTTP(S) proxy"}
	a.Probes = []diagnostics.Probe{{Endpoint: 1, Stage: "TLS", Status: diagnostics.Pass, Trust: "validated", Chain: []diagnostics.Cert{{Issuer: "origin CA"}}}}
	b.Probes = []diagnostics.Probe{{Endpoint: 1, Stage: "TLS", Status: diagnostics.Pass, Trust: "validated", Chain: []diagnostics.Cert{{Issuer: "local corporate CA"}}}}
	if c := Compare(a, b); len(c.Changed) != 1 || !strings.Contains(c.Changed[0].Comparison, "possible TLS interception, not proof") || c.Count != 0 {
		t.Fatalf("wanted qualified evidence across different routes: %+v", c)
	}
	b.Probes[0].Trust = "failed"
	if c := Compare(a, b); len(c.Changed) != 0 {
		t.Fatalf("trust failure alone is not evidence of interception: %+v", c)
	}
}

func TestSurveyExportAndComparison(t *testing.T) {
	a := diagnostics.DemoSurvey(diagnostics.DemoSurveyPlan())
	b := diagnostics.DemoSurvey(diagnostics.DemoSurveyPlan())
	a.Demo, b.Demo = false, false
	b.Probes[0].Outcome = diagnostics.TimedOut
	b.Probes[0].Observation = "Probe timed out"
	b.Probes = b.Probes[:len(b.Probes)-1]
	b.Partial = true
	c := Compare(a, b)
	if len(c.Changed) != 1 || len(c.Incomparable) != 1 || !c.ComparisonPartial ||
		c.Changed[0].Check != "01 / dns" || !strings.Contains(c.Changed[0].Comparison, diagnostics.TimedOut) {
		t.Fatalf("unexpected survey comparison: %+v", c)
	}
	for _, format := range []string{"markdown", "json"} {
		var out bytes.Buffer
		if err := Write(&out, a, format, false); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"http3", "advertised", "UDP 443/QUIC", "Endpoint 01"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s omits %q", format, want)
			}
		}
		if strings.Contains(out.String(), "service.example") {
			t.Errorf("%s leaked a destination", format)
		}
	}
}

func TestSurveyComparisonNormalizesLegacyConnectionFailures(t *testing.T) {
	for _, tc := range []struct {
		stage, source, observation string
		same                       bool
	}{
		{"ipv4", "TCP connect", "Connection refused", true},
		{"ipv6", "TCP connect", "Address 1: Connection reset; Address 2: Connection refused", true},
		{"http", "HTTP response", "Connection refused", true},
		{"websocket", "WebSocket Upgrade response", "Connection reset", true},
		{"http", "HTTP response", "HTTP 403", false},
		{"https", "Proxy CONNECT response", "Proxy CONNECT returned HTTP 403", false},
		{"dns", "System resolver", "DNS sinkhole response", false},
	} {
		t.Run(tc.stage+"/"+tc.observation, func(t *testing.T) {
			a := diagnostics.Session{
				Mode: diagnostics.SurveyMode, ComparableKey: "fixture",
				SurveyChecks: []diagnostics.SurveyCheck{{Endpoint: 1, Test: tc.stage}},
				Probes: []diagnostics.Probe{{
					Endpoint: 1, Stage: tc.stage, Status: diagnostics.Denied, Outcome: diagnostics.ExplicitDenied,
					Source: tc.source, Observation: tc.observation,
				}},
			}
			b := a
			b.Probes = append([]diagnostics.Probe(nil), a.Probes...)
			b.Probes[0].Outcome, b.Probes[0].Status, b.Probes[0].Source = diagnostics.Unreachable, diagnostics.Fail, "TCP connect"
			for _, diff := range []Comparison{Compare(a, b), Compare(b, a)} {
				if diff.Count != 1 || (len(diff.Changed) == 0) != tc.same {
					t.Fatalf("unexpected comparison: %+v", diff)
				}
			}
		})
	}
}

func TestComparisonCompatibilityAndScope(t *testing.T) {
	a, b := diagnostics.Demo(0), diagnostics.Demo(1)
	diff := Compare(a, b)
	if diff.Count != 4 || len(diff.Changed) != 1 || !strings.Contains(diff.Changed[0].Comparison, "403") {
		t.Fatalf("%+v", diff)
	}
	b.Routes[0] = "Different route"
	diff = Compare(a, b)
	if diff.Count != 0 || len(diff.Incomparable) == 0 {
		t.Fatalf("%+v", diff)
	}
	b = diagnostics.Demo(3)
	b.Probes[2].Chain[0].Fingerprint = "Changed fingerprint"
	diff = Compare(a, b)
	var out bytes.Buffer
	if err := WriteComparison(&out, diff, "markdown"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "does not establish interception") {
		t.Fatal(out.String())
	}
	for i, f := range b.Findings {
		if f.Probe < 0 || f.Probe >= len(b.Probes) {
			t.Errorf("finding %d lacks an evidence reference", i)
		}
	}
}
