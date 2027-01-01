package reports

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
)

type Difference struct {
	Check      string `json:"check"`
	Baseline   string `json:"baseline"`
	Comparison string `json:"comparison"`
}

type Comparison struct {
	BaselineLabel     string       `json:"-"`
	ComparisonLabel   string       `json:"-"`
	BaselineNetwork   string       `json:"-"`
	ComparisonNetwork string       `json:"-"`
	Schema            int          `json:"schema_version"`
	Baseline          string       `json:"baseline_id"`
	Comparison        string       `json:"comparison_id"`
	Demo              bool         `json:"demo"`
	BaselinePartial   bool         `json:"baseline_partial"`
	ComparisonPartial bool         `json:"comparison_partial"`
	Changed           []Difference `json:"changed"`
	Incomparable      []string     `json:"incomparable"`
	Count             int          `json:"comparable_checks"`
}

func Compare(a, b diagnostics.Session) Comparison {
	c := Comparison{Schema: 1, Baseline: a.ID, Comparison: b.ID, Demo: a.Demo || b.Demo, BaselinePartial: a.Partial, ComparisonPartial: b.Partial, Changed: []Difference{}, Incomparable: []string{}}
	c.BaselineLabel, c.ComparisonLabel = a.Label, b.Label
	c.BaselineNetwork, c.ComparisonNetwork = a.FriendlyNetwork, b.FriendlyNetwork
	if a.Demo != b.Demo || a.Schema != b.Schema || a.Platform != b.Platform || a.Mode != b.Mode ||
		a.ComparableKey == "" || a.ComparableKey != b.ComparableKey || a.TimeoutSeconds != b.TimeoutSeconds ||
		!slices.Equal(a.Protocols, b.Protocols) {
		c.Incomparable = append(c.Incomparable, "Targets, platform, configuration, dataset or probe version differ or are unknown.")
		return c
	}
	key := func(p diagnostics.Probe) string { return fmt.Sprintf("%02d / %s", p.Endpoint, p.Stage) }
	if a.Mode == diagnostics.SurveyMode {
		left, right := map[string]diagnostics.Probe{}, map[string]diagnostics.Probe{}
		for _, p := range a.Probes {
			left[key(p)] = p
		}
		for _, p := range b.Probes {
			right[key(p)] = p
		}
		for _, check := range a.SurveyChecks {
			k := key(diagnostics.Probe{Endpoint: check.Endpoint, Stage: check.Test})
			p, q := left[k], right[k]
			if p.Outcome == "" || q.Outcome == "" || p.Status == diagnostics.Canceled || q.Status == diagnostics.Canceled {
				c.Incomparable = append(c.Incomparable, k+" — observation missing or not completed")
				continue
			}
			c.Count++
			l, r := comparisonSurveyOutcome(p), comparisonSurveyOutcome(q)
			if l != r {
				c.Changed = append(c.Changed, Difference{k, l + " · " + p.Observation, r + " · " + q.Observation})
			}
		}
		return c
	}
	available := func(p diagnostics.Probe) bool {
		switch p.Status {
		case diagnostics.Unavailable, diagnostics.Skipped, diagnostics.Canceled, diagnostics.Pending, diagnostics.Running:
			return false
		}
		return true
	}
	fmtValue := func(p diagnostics.Probe) string {
		v := Value(p) + " · " + Elapsed(p)
		if p.Stage == "TLS" {
			v += " · " + p.Trust
			if p.TLSVersion != "" && p.TLSVersion != "0x0000" {
				v += " · " + p.TLSVersion
			}
		}
		return v
	}
	right := map[string]diagnostics.Probe{}
	for _, p := range b.Probes {
		right[key(p)] = p
	}
	for _, p := range a.Probes {
		k := key(p)
		q, ok := right[k]
		delete(right, k)
		if !ok || !available(p) || !available(q) {
			c.Incomparable = append(c.Incomparable, k+" — observation missing or not completed")
			continue
		}
		if n := p.Endpoint; n > 0 {
			switch {
			case n > len(a.Routes) || n > len(b.Routes):
				c.Incomparable = append(c.Incomparable, k+" — route observation missing")
				continue
			case a.Routes[n-1] != b.Routes[n-1]:
				c.Incomparable = append(c.Incomparable, k+" — observed routes differ")
				if p.Stage == "TLS" && p.Trust == "validated" && q.Trust == "validated" &&
					len(p.Chain) > 0 && len(q.Chain) > 0 && p.Chain[0].Issuer != "" && q.Chain[0].Issuer != "" && p.Chain[0].Issuer != q.Chain[0].Issuer &&
					directAndProxied(a.Routes[n-1], b.Routes[n-1]) {
					c.Changed = append(c.Changed, Difference{k + " issuer", "Validated on recorded route", "Validated with a different issuer; possible TLS interception, not proof (rotation or alternate backend also possible)"})
				}
				continue
			case a.Routes[n-1] == "Configured HTTP(S) proxy":
				c.Incomparable = append(c.Incomparable, k+" — proxy path equivalence not established")
				continue
			}
		}
		c.Count++
		if l, r := fmtValue(p), fmtValue(q); l != r {
			c.Changed = append(c.Changed, Difference{k, l, r})
		}
		if p.Stage == "TLS" && len(p.Chain) > 0 && len(q.Chain) > 0 {
			fa, fb := p.Chain[0].Fingerprint, q.Chain[0].Fingerprint
			if fa == "" || fb == "" {
				c.Incomparable = append(c.Incomparable, k+" — identifying certificate metadata was not retained")
			} else if fa != fb {
				c.Changed = append(c.Changed, Difference{k + " leaf fingerprint", "Observed", "Changed; does not establish interception"})
			}
		}
	}
	for k := range right {
		c.Incomparable = append(c.Incomparable, k+" — no baseline observation")
	}
	for i := max(len(a.Routes), len(b.Routes)); i < len(a.Protocols); i++ {
		c.Incomparable = append(c.Incomparable, fmt.Sprintf("%02d — no route or observations in either recording", i+1))
	}
	slices.Sort(c.Incomparable)
	return c
}

func comparisonSurveyOutcome(p diagnostics.Probe) string {
	if p.Outcome != diagnostics.ExplicitDenied {
		return p.Outcome
	}
	refusedOrReset := func(evidence string) bool {
		return evidence == "Connection refused" || evidence == "Connection reset"
	}
	switch p.Source {
	case "TCP connect", "HTTP response", "WebSocket Upgrade response", "Go TLS verifier":
		if refusedOrReset(p.Observation) {
			return diagnostics.Unreachable
		}
	}
	if p.Source == "TCP connect" && (p.Stage == "ipv4" || p.Stage == "ipv6") {
		for i, evidence := range strings.Split(p.Observation, "; ") {
			reason, ok := strings.CutPrefix(evidence, fmt.Sprintf("Address %d: ", i+1))
			if !ok || !refusedOrReset(reason) {
				return p.Outcome
			}
		}
		return diagnostics.Unreachable
	}
	return p.Outcome
}

func directAndProxied(a, b string) bool {
	const direct = "Direct (system routing)"
	const proxy = "Configured HTTP(S) proxy"
	return a == direct && b == proxy || a == proxy && b == direct
}

func RecordingLabel(id string, partial bool) string {
	if partial {
		return id + " (partial)"
	}
	return id
}

func WriteComparison(w io.Writer, c Comparison, format string) error {
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(c)
	}
	if format != "markdown" {
		return fmt.Errorf("format must be markdown or json")
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# TRACR Recording Comparison")
	if c.Demo {
		fmt.Fprintln(&b, "\n**DEMO — synthetic data.**")
	}
	fmt.Fprintf(&b, "\nBaseline: %s  \nComparison: %s\n\n%d %s; %d %s. A difference does not establish a policy change.\n",
		MarkdownText(RecordingLabel(c.Baseline, c.BaselinePartial)),
		MarkdownText(RecordingLabel(c.Comparison, c.ComparisonPartial)),
		c.Count, noun(c.Count, "comparable check", "comparable checks"),
		len(c.Changed), noun(len(c.Changed), "changed observation", "changed observations"))
	fmt.Fprintln(&b, "\n## Changed observations")
	for _, d := range c.Changed {
		fmt.Fprintf(&b, "\n- %s: %s → %s\n", MarkdownText(d.Check), MarkdownText(d.Baseline), MarkdownText(d.Comparison))
	}
	fmt.Fprintln(&b, "\n## Missing or incomparable")
	for _, s := range c.Incomparable {
		fmt.Fprintf(&b, "\n- %s\n", MarkdownText(s))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func noun(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
