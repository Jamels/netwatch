package transparency

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/privacy"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type dummyConn struct{ net.Conn }

func (dummyConn) Close() error { return nil }

func TestRunAuditDetectsRestrictionsSinkholeInterceptionAndCaptivePortal(t *testing.T) {
	opts := AuditorOptions{
		Timeout:              200 * time.Millisecond,
		ApprovedDNSDomains:   []string{"example.com", "one.one.one.one"},
		ApprovedTLSTargets:   []string{"example.com:443"},
		ApprovedHTTPCheckURL: "http://connectivitycheck.gstatic.com/generate_204",
		ApprovedProtocols: []ApprovedProtocolTarget{
			{Name: "HTTPS", Target: "example.com", Port: 443},
			{Name: "DNS-over-TLS", Target: "1.1.1.1", Port: 853},
		},
		LookupIP: func(_ context.Context, host string) ([]net.IP, error) {
			if host == "example.com" {
				return []net.IP{net.ParseIP("127.0.0.1")}, nil // sinkhole
			}
			return []net.IP{net.ParseIP("1.1.1.1")}, nil
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			if strings.HasSuffix(addr, ":853") {
				return nil, timeoutErr{}
			}
			return dummyConn{}, nil
		},
		DialTLS: func(_ context.Context, _ string, cfg *tls.Config) (tls.ConnectionState, error) {
			if !cfg.InsecureSkipVerify {
				return tls.ConnectionState{}, errors.New("x509: certificate signed by unknown authority")
			}
			return tls.ConnectionState{
				Version: tls.VersionTLS13,
				PeerCertificates: []*x509.Certificate{{
					Subject:   pkix.Name{CommonName: "example.com"},
					Issuer:    pkix.Name{CommonName: "Corp-Inspection-Proxy-CA"},
					NotBefore: time.Now().Add(-time.Hour),
					NotAfter:  time.Now().Add(24 * time.Hour),
				}},
			}, nil
		},
		HTTPGet: func(_ context.Context, _ string) (int, http.Header, string, error) {
			h := http.Header{}
			h.Set("Location", "https://portal.corp.local/login")
			h.Set("Via", "1.1 corp-squid-proxy")
			return http.StatusFound, h, "", nil
		},
		Getenv: func(k string) string {
			if k == "HTTPS_PROXY" {
				return "http://proxy.corp.local:8080"
			}
			return ""
		},
	}

	rep := RunAudit(context.Background(), "CorpGuest-WiFi", "wlan0", "192.168.50.1", false, opts)
	if rep.DNS.FilteringStatus != "suspected" {
		t.Fatalf("expected DNS filtering suspected, got %q", rep.DNS.FilteringStatus)
	}
	if rep.DNS.DoT853Reachable != "timeout" || rep.DNS.DoH443Reachable != "reachable" {
		t.Fatalf("unexpected DoT/DoH reachability: dot=%s doh=%s", rep.DNS.DoT853Reachable, rep.DNS.DoH443Reachable)
	}
	if len(rep.TLS) != 1 || !rep.TLS[0].InterceptionSuspect || rep.TLS[0].ChainVerified {
		t.Fatalf("expected TLS interception suspect on untrusted proxy CA: %+v", rep.TLS)
	}
	if !rep.CaptivePortal.Detected || !rep.Proxy.TransparentProxy || len(rep.Proxy.ConfiguredEnvVars) != 1 {
		t.Fatalf("expected captive portal + proxy detection: captive=%+v proxy=%+v", rep.CaptivePortal, rep.Proxy)
	}

	// Verify epistemic levels are present and never claim active logging
	levels := map[EvidenceLevel]bool{}
	for _, f := range rep.Findings {
		levels[f.Level] = true
		if strings.Contains(strings.ToLower(f.Detail), "actively logging") && !strings.Contains(strings.ToLower(f.Detail), "does not prove") {
			t.Fatalf("finding must not claim active logging: %+v", f)
		}
	}
	if !levels[EvidenceObserved] || !levels[EvidenceInferred] || !levels[EvidenceTheoretical] || !levels[EvidenceUnknown] {
		t.Fatalf("expected all 4 epistemic levels in findings, got %+v", levels)
	}

	// Verify privacy sanitization strips raw SSID & gateway IP before storage
	p := privacy.NewPseudonymizer(false)
	SanitizeAuditReport(&rep, p)
	if rep.NetworkLabel != "NET-01" || rep.GatewayIP != "GW-01" {
		t.Fatalf("expected pseudonymized NET-01 / GW-01, got %q / %q", rep.NetworkLabel, rep.GatewayIP)
	}
}

func TestCompareAuditsDetectsPolicyChanges(t *testing.T) {
	a := AuditReport{
		PolicyFingerprint: "aaa111",
		DNS:               DNSAuditResult{FilteringStatus: "none_observed"},
		Protocols:         []ProtocolProbeResult{{Name: "DNS-over-TLS", Port: 853, Status: "reachable"}},
		TLS:               []TLSCertAuditResult{{Target: "example.com:443", InterceptionSuspect: false}},
	}
	b := AuditReport{
		PolicyFingerprint: "bbb222",
		DNS:               DNSAuditResult{FilteringStatus: "suspected"},
		Protocols:         []ProtocolProbeResult{{Name: "DNS-over-TLS", Port: 853, Status: "timeout"}},
		TLS:               []TLSCertAuditResult{{Target: "example.com:443", InterceptionSuspect: true}},
		CaptivePortal:     CaptivePortalResult{Detected: true},
	}
	diffs := CompareAudits(a, b)
	if len(diffs) < 4 {
		t.Fatalf("expected >= 4 policy diffs, got %+v", diffs)
	}
}

func TestAssessExposureAndPostureDiff(t *testing.T) {
	openRep := AuditReport{
		PolicyFingerprint: "open1",
		DNS:               DNSAuditResult{FilteringStatus: "none_observed", DoT853Reachable: "reachable", DoH443Reachable: "reachable"},
		Protocols:         []ProtocolProbeResult{{Name: "HTTPS", Port: 443, Status: "reachable"}},
		TLS:               []TLSCertAuditResult{{Target: "example.com:443", Reachable: true, ChainVerified: true}},
	}
	openRep.Exposure = assessExposure(openRep)
	if openRep.Exposure.OverallPosture != "open_with_metadata_exposure" {
		t.Fatalf("expected open_with_metadata_exposure, got %q", openRep.Exposure.OverallPosture)
	}
	if openRep.Exposure.Level != EvidenceTheoretical {
		t.Fatalf("expected theoretical evidence level for open metadata exposure, got %q", openRep.Exposure.Level)
	}

	restrictedRep := AuditReport{
		PolicyFingerprint: "rest1",
		DNS:               DNSAuditResult{FilteringStatus: "suspected", DoT853Reachable: "timeout", DoH443Reachable: "reachable"},
		Protocols:         []ProtocolProbeResult{{Name: "DNS-over-TLS", Port: 853, Status: "timeout"}},
		TLS:               []TLSCertAuditResult{{Target: "example.com:443", Reachable: true, ChainVerified: true}},
	}
	restrictedRep.Exposure = assessExposure(restrictedRep)
	if restrictedRep.Exposure.OverallPosture != "restricted" {
		t.Fatalf("expected restricted posture, got %q", restrictedRep.Exposure.OverallPosture)
	}

	intermediaryRep := AuditReport{
		PolicyFingerprint: "int1",
		TLS:               []TLSCertAuditResult{{Target: "example.com:443", Reachable: true, InterceptionSuspect: true}},
	}
	intermediaryRep.Exposure = assessExposure(intermediaryRep)
	if intermediaryRep.Exposure.OverallPosture != "intermediary_detected" {
		t.Fatalf("expected intermediary_detected, got %q", intermediaryRep.Exposure.OverallPosture)
	}

	diffs := CompareAudits(openRep, restrictedRep)
	foundPosture := false
	for _, d := range diffs {
		if strings.Contains(d, "Privacy exposure posture changed") {
			foundPosture = true
		}
	}
	if !foundPosture {
		t.Fatalf("expected privacy exposure posture diff, got %+v", diffs)
	}
}

func TestAuditRedactsProxyCredentialsHostsAndIPv6(t *testing.T) {
	rep := AuditReport{
		DNS:           DNSAuditResult{Queries: []DNSProbeRecord{{Domain: "secret.internal", Addresses: []string{"fd00::1234"}}}},
		Proxy:         ProxyAuditResult{ConfiguredEnvVars: []string{"HTTPS_PROXY=http://alice:password@secret.internal:8080"}},
		TLS:           []TLSCertAuditResult{{Target: "secret.internal:443", Subject: "secret.internal", Issuer: "Private CA"}},
		CaptivePortal: CaptivePortalResult{RedirectURL: "https://secret.internal/login?token=secret-token", Summary: "redirect to https://secret.internal/login?token=secret-token"},
		Findings:      []Finding{{Detail: "host secret.internal at fd00::1234 via Private CA", Evidence: "http://alice:password@secret.internal:8080"}},
	}
	SanitizeAuditReport(&rep, privacy.NewPseudonymizer(false))
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"alice", "password", "secret.internal", "fd00::1234", "secret-token", "Private CA"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("identifier leaked: %q", secret)
		}
	}
	if len(rep.Proxy.ConfiguredEnvVars) != 1 || !strings.HasPrefix(rep.Proxy.ConfiguredEnvVars[0], "HTTPS_PROXY=") {
		t.Fatal("proxy presence lost")
	}
}
