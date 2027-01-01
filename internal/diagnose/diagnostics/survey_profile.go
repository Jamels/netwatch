package diagnostics

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
)

const SurveyMode = "Network Policy Survey"

type SurveyCheck struct {
	Endpoint int    `json:"endpoint"`
	Test     string `json:"test"`
}

type surveyEndpoint struct {
	URL      string   `json:"url"`
	Tests    []string `json:"tests"`
	Expected int      `json:"expected_http_status,omitempty"`
}

type surveyProfile struct {
	Version   int              `json:"version"`
	Name      string           `json:"name"`
	Timeout   int              `json:"timeout_seconds"`
	Endpoints []surveyEndpoint `json:"endpoints"`
}

func LoadSurveyProfile(path string) (Plan, error) {
	f, err := os.Open(path)
	if err != nil {
		return Plan{}, errors.New("could not open survey profile")
	}
	defer f.Close()
	const max = 64 << 10
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > max {
		return Plan{}, errors.New("survey profile must be a regular file up to 64 KiB")
	}
	d := json.NewDecoder(io.LimitReader(f, max+1))
	d.DisallowUnknownFields()
	var p surveyProfile
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return Plan{}, errors.New("invalid survey profile JSON")
	}
	return makeSurvey(p)
}

func makeSurvey(p surveyProfile) (Plan, error) {
	name := Clean(strings.TrimSpace(p.Name), 80)
	if p.Version != 1 || len(p.Endpoints) < 1 || len(p.Endpoints) > 8 || p.Timeout < 1 || p.Timeout > 30 || name == "" {
		return Plan{}, errors.New("invalid v1 survey profile: require a name, 1–8 destinations and a 1–30 second timeout")
	}
	plan := Plan{Mode: SurveyMode, Profile: name, Timeout: time.Duration(p.Timeout) * time.Second}
	for i, endpoint := range p.Endpoints {
		raw := endpoint.URL
		scheme := ""
		lower := strings.ToLower(raw)
		if strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
			scheme, _, _ = strings.Cut(lower, "://")
			transport := "http"
			if scheme == "wss" {
				transport = "https"
			}
			raw = transport + raw[len(scheme):]
		}
		t, err := ParseTarget(raw)
		if err != nil {
			return Plan{}, fmt.Errorf("destination %d: %w", i+1, err)
		}
		if scheme != "" {
			t.URL.Scheme = scheme
		}
		if endpoint.Expected != 0 && (!slices.Contains(endpoint.Tests, "app_endpoint") || endpoint.Expected < 200 || endpoint.Expected > 599) {
			return Plan{}, fmt.Errorf("destination %d: expected status requires an application test and must be 200–599", i+1)
		}
		t.Expected = endpoint.Expected
		if len(endpoint.Tests) == 0 {
			return Plan{}, fmt.Errorf("destination %d has no tests", i+1)
		}
		seen := map[string]bool{}
		for _, test := range endpoint.Tests {
			if seen[test] || !validSurveyTest(test, t) {
				return Plan{}, fmt.Errorf("destination %d has a duplicate, unknown or incompatible test", i+1)
			}
			seen[test] = true
			plan.Survey = append(plan.Survey, SurveyCheck{i + 1, test})
		}
		plan.Targets = append(plan.Targets, t)
	}
	sort.SliceStable(plan.Survey, func(i, j int) bool {
		a, b := plan.Survey[i], plan.Survey[j]
		if a.Endpoint != b.Endpoint {
			return a.Endpoint < b.Endpoint
		}
		return a.Test != "http3" && b.Test == "http3"
	})
	return plan, nil
}

func DemoSurveyPlan() Plan {
	p, _ := makeSurvey(surveyProfile{Version: 1, Name: "Offline survey", Timeout: 5, Endpoints: []surveyEndpoint{
		{URL: "https://service.example", Tests: []string{"dns", "https", "http3", "tls_validation", "proxy", "ipv6"}},
		{URL: "wss://service.example/socket", Tests: []string{"websocket"}},
	}})
	return p
}

func DemoSurvey(plan Plan) Session {
	s := NewSession("demo-survey", plan, []byte("offline synthetic survey comparison key"))
	s.Demo, s.Partial = true, false
	for _, check := range plan.Survey {
		p := Probe{Endpoint: check.Endpoint, Stage: check.Test, Source: "Synthetic survey fixture"}
		switch check.Test {
		case "http3":
			p = surveyResult(p, TimedOut, "No QUIC response", "UDP 443/QUIC may be blocked or dropped; HTTPS over TCP: available.")
			p.AltSvcH3 = "advertised"
		case "websocket":
			p = surveyResult(p, ExplicitDenied, "HTTP 403", "The application or an intermediary denied the Upgrade.")
		case "ipv6":
			p = surveyResult(p, Unsupported, "No IPv6 address for destination", "IPv6 could not be tested.")
		default:
			p = surveyResult(p, Available, "Successful synthetic observation", "Observed access in an offline fixture.")
		}
		s.Probes = append(s.Probes, p)
	}
	s.Completed = &s.Started
	s.SurveySummary = surveySummary(s)
	return s
}

func validSurveyTest(test string, target Target) bool {
	scheme := target.URL.Scheme
	switch test {
	case "dns", "proxy", "ipv4", "ipv6":
		return true
	case "http":
		return scheme == "http"
	case "https", "tls_validation":
		return scheme == "https"
	case "http3":
		return scheme == "https" && target.URL.Port() == "443"
	case "app_endpoint":
		return scheme == "http" || scheme == "https"
	case "websocket":
		return scheme == "ws" || scheme == "wss"
	}
	return false
}

func DefaultSurvey(saved string, timeout int) (Plan, error) {
	p := surveyProfile{Version: 1, Name: "Default survey", Timeout: timeout}
	for _, raw := range []string{"google.com", saved} {
		if raw == "" {
			continue
		}
		t, err := ParseTarget(raw)
		if err != nil {
			return Plan{}, err
		}
		if len(p.Endpoints) != 0 && p.Endpoints[0].URL == t.URL.String() {
			continue
		}
		tests := []string{"dns", "proxy", "ipv4", "ipv6", t.URL.Scheme}
		if t.URL.Scheme == "https" {
			tests = append(tests, "tls_validation")
			if t.URL.Port() == "443" {
				tests = append(tests, "http3")
			}
		}
		p.Endpoints = append(p.Endpoints, surveyEndpoint{URL: t.URL.String(), Tests: tests})
	}
	return makeSurvey(p)
}

func (p Plan) SurveyScope(check SurveyCheck) string {
	target := p.Targets[check.Endpoint-1]
	switch check.Test {
	case "dns":
		return "System resolver for " + target.URL.Hostname()
	case "proxy":
		return "Inspect system proxy route for " + target.URL.String()
	case "ipv4":
		return "IPv4 TCP connect to " + target.URL.Host
	case "ipv6":
		return "IPv6 TCP connect to " + target.URL.Host
	case "tls_validation":
		return "TLS validation for " + target.URL.Host
	case "websocket":
		return "WebSocket Upgrade (no frames) to " + target.URL.String()
	case "http3":
		return "Verified QUIC/HTTP/3 HEAD over UDP 443 to " + target.URL.String()
	default:
		scope := "HEAD " + target.URL.String()
		if check.Test == "app_endpoint" && target.Expected != 0 {
			return fmt.Sprintf("%s; expect HTTP %d", scope, target.Expected)
		}
		return scope
	}
}
