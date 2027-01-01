package diagnostics

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
	"time"
)

const Version = 1

type Status string

const (
	Pass         Status = "PASS"
	Fail         Status = "FAIL"
	Denied       Status = "DENIED"
	Timeout      Status = "TIMEOUT"
	Unavailable  Status = "N/A"
	Skipped      Status = "SKIP"
	Canceled     Status = "CANCELED"
	Inconclusive Status = "INCONCLUSIVE"
	Pending      Status = "PENDING"
	Running      Status = "RUN"
)

type Cert struct {
	Subject     string    `json:"subject,omitempty"`
	Issuer      string    `json:"issuer,omitempty"`
	Names       []string  `json:"names,omitempty"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"sha256,omitempty"`
}

type Probe struct {
	Endpoint       int            `json:"endpoint"`
	Stage          string         `json:"stage"`
	Status         Status         `json:"status"`
	Elapsed        *time.Duration `json:"duration_ns,omitempty"`
	Category       string         `json:"category,omitempty"`
	Observation    string         `json:"observation"`
	Source         string         `json:"source"`
	Limitation     string         `json:"limitation,omitempty"`
	Detail         string         `json:"detail,omitempty"`
	HTTPStatus     int            `json:"http_status,omitempty"`
	TLSVersion     string         `json:"tls_version,omitempty"`
	ALPN           string         `json:"alpn,omitempty"`
	Trust          string         `json:"trust,omitempty"`
	Hostname       string         `json:"hostname_validation,omitempty"`
	Chain          []Cert         `json:"chain,omitempty"`
	Outcome        string         `json:"survey_outcome,omitempty"`
	Interpretation string         `json:"interpretation,omitempty"`
	AltSvcH3       string         `json:"alt_svc_h3,omitempty"`
	ConnectStatus  int            `json:"connect_status,omitempty"`
}

type Finding struct {
	Summary    string `json:"summary"`
	Probe      int    `json:"probe_index"`
	Confidence string `json:"confidence"`
	Limitation string `json:"limitation,omitempty"`
}

type Session struct {
	Schema          int             `json:"schema_version"`
	ID              string          `json:"id"`
	Label           string          `json:"label"`
	Mode            string          `json:"mode"`
	Started         time.Time       `json:"started_at"`
	Completed       *time.Time      `json:"completed_at,omitempty"`
	Platform        string          `json:"platform"`
	Scope           string          `json:"scope"`
	Targets         []string        `json:"targets"`
	ComparableKey   string          `json:"comparison_key,omitempty"`
	Protocols       []string        `json:"protocols"`
	TimeoutSeconds  int             `json:"timeout_seconds"`
	Routes          []string        `json:"routes"`
	Probes          []Probe         `json:"probes"`
	Findings        []Finding       `json:"findings"`
	Partial         bool            `json:"partial"`
	Demo            bool            `json:"demo"`
	SurveySummary   string          `json:"survey_summary,omitempty"`
	SurveyChecks    []SurveyCheck   `json:"survey_checks,omitempty"`
	Network         *NetworkContext `json:"network,omitempty"`
	FriendlyNetwork string          `json:"friendly_network,omitempty"`
}

type Plan struct {
	Mode        string
	Targets     []Target
	Timeout     time.Duration
	Local       bool
	Profile     string
	Description string
	Survey      []SurveyCheck
}

func NewSession(id string, plan Plan, secret []byte) Session {
	s := Session{Schema: Version, ID: id, Label: plan.Mode, Mode: plan.Mode, Started: time.Now().UTC(),
		Platform: runtime.GOOS + "/" + runtime.GOARCH, TimeoutSeconds: int(plan.Timeout.Seconds()), Partial: true}
	h := hmac.New(sha256.New, secret)
	for _, target := range plan.Targets {
		display := target.URL.Scheme + "://" + target.URL.Host
		s.Targets = append(s.Targets, display)
		s.Protocols = append(s.Protocols, target.URL.Scheme)
		fmt.Fprintf(h, "\x00%s\x00%d", target.URL.String(), target.Expected)
	}
	for _, check := range plan.Survey {
		fmt.Fprintf(h, "\x00survey:%d:%s", check.Endpoint, check.Test)
	}
	if len(secret) >= 32 {
		s.ComparableKey = hex.EncodeToString(h.Sum(nil))
	}
	s.Scope = "One HEAD request per endpoint; no redirects or authentication."
	if plan.Local {
		s.Scope = "Local network configuration. " + s.Scope
	}
	if plan.Mode == SurveyMode {
		s.Scope = "Only profile-listed destinations and tests; no redirects, authentication, or alternate-route retries."
		s.SurveyChecks = append([]SurveyCheck(nil), plan.Survey...)
		s.SurveySummary = surveySummary(s)
	}
	return s
}

func Findings(probes []Probe) []Finding {
	out := make([]Finding, 0, len(probes))
	for i, p := range probes {
		switch p.Status {
		case Fail, Denied, Timeout, Inconclusive, Unavailable, Canceled:
			summary := p.Observation
			if !strings.HasPrefix(p.Observation, p.Stage+" ") && !strings.HasPrefix(p.Observation, p.Stage+":") {
				summary = p.Stage + ": " + p.Observation
			}
			out = append(out, Finding{summary, i, "Observed outcome; cause not established", p.Limitation})
		case Pass:
			if p.Stage == "HTTP" {
				out = append(out, Finding{p.Observation, i, "Observed response", "Reachability does not establish full application functionality."})
			}
		}
	}
	return out
}

func (s Session) Redacted() Session {
	s.Network = nil
	s.FriendlyNetwork = ""
	if s.Demo {
		return s
	}
	s.Label = s.Mode
	s.Targets = append([]string(nil), s.Targets...)
	for i := range s.Targets {
		s.Targets[i] = fmt.Sprintf("Endpoint %02d", i+1)
	}
	s.Probes = append([]Probe(nil), s.Probes...)
	for i := range s.Probes {
		p := &s.Probes[i]
		p.Detail = ""
		p.Chain = append([]Cert(nil), p.Chain...)
		for j := range p.Chain {
			p.Chain[j].Subject, p.Chain[j].Issuer, p.Chain[j].Fingerprint, p.Chain[j].Names = "", "", "", nil
		}
	}
	return s
}
