package transparency

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jamels/netwatch/internal/privacy"
)

// ApprovedProtocolTarget defines one bounded, non-invasive reachability target.
type ApprovedProtocolTarget struct {
	Name   string
	Target string
	Port   int
}

// AuditorOptions configures approved destinations and injectable dependencies for testing.
type AuditorOptions struct {
	Timeout              time.Duration
	ApprovedDNSDomains   []string
	ApprovedTLSTargets   []string
	ApprovedHTTPCheckURL string
	ApprovedProtocols    []ApprovedProtocolTarget

	LookupIP func(ctx context.Context, host string) ([]net.IP, error)
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	DialTLS  func(ctx context.Context, addr string, cfg *tls.Config) (tls.ConnectionState, error)
	HTTPGet  func(ctx context.Context, rawURL string) (statusCode int, headers http.Header, bodySnippet string, err error)
	Getenv   func(string) string
	SysProxy func(ctx context.Context) string
}

// DefaultApprovedProtocols returns the default non-invasive reachability targets.
func DefaultApprovedProtocols() []ApprovedProtocolTarget {
	return []ApprovedProtocolTarget{
		{Name: "HTTP", Target: "example.com", Port: 80},
		{Name: "HTTPS", Target: "example.com", Port: 443},
		{Name: "DNS-over-TLS", Target: "1.1.1.1", Port: 853},
		{Name: "SSH", Target: "github.com", Port: 22},
	}
}

func withDefaults(opts AuditorOptions) AuditorOptions {
	if opts.Timeout <= 0 {
		opts.Timeout = 2500 * time.Millisecond
	}
	if len(opts.ApprovedDNSDomains) == 0 {
		opts.ApprovedDNSDomains = []string{"example.com", "one.one.one.one"}
	}
	if len(opts.ApprovedTLSTargets) == 0 {
		opts.ApprovedTLSTargets = []string{"example.com:443", "one.one.one.one:443"}
	}
	if strings.TrimSpace(opts.ApprovedHTTPCheckURL) == "" {
		opts.ApprovedHTTPCheckURL = "http://connectivitycheck.gstatic.com/generate_204"
	}
	if len(opts.ApprovedProtocols) == 0 {
		opts.ApprovedProtocols = DefaultApprovedProtocols()
	}
	if opts.LookupIP == nil {
		opts.LookupIP = defaultLookupIP
	}
	if opts.Dial == nil {
		d := &net.Dialer{}
		opts.Dial = d.DialContext
	}
	if opts.DialTLS == nil {
		opts.DialTLS = defaultDialTLS
	}
	if opts.HTTPGet == nil {
		opts.HTTPGet = defaultHTTPGet
	}
	if opts.Getenv == nil {
		opts.Getenv = os.Getenv
	}
	return opts
}

func defaultLookupIP(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

func defaultDialTLS(ctx context.Context, addr string, cfg *tls.Config) (tls.ConnectionState, error) {
	d := &net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return tc.ConnectionState(), nil
}

func defaultHTTPGet(ctx context.Context, rawURL string) (int, http.Header, string, error) {
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("User-Agent", "NetWatch-Transparency/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, resp.Header.Clone(), string(body), nil
}

// RunAudit performs a bounded, non-invasive network transparency and restriction audit.
func RunAudit(ctx context.Context, networkLabel, ifaceName, gatewayIP string, rawIDs bool, opts AuditorOptions) AuditReport {
	if opts.LookupIP == nil {
		opts.LookupIP = defaultLookupIP
	}
	opts = withDefaults(opts)
	now := time.Now().UTC()

	rep := AuditReport{
		ID:             fmt.Sprintf("pa-%s", now.Format("20060102-150405")),
		Timestamp:      now,
		NetworkLabel:   networkLabel,
		InterfaceName:  ifaceName,
		GatewayIP:      gatewayIP,
		RawIdentifiers: rawIDs,
	}

	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		rep.DNS = auditDNS(ctx, opts)
	}()

	go func() {
		defer wg.Done()
		rep.Protocols = auditProtocols(ctx, opts)
	}()

	go func() {
		defer wg.Done()
		rep.TLS = auditTLS(ctx, opts)
	}()

	go func() {
		defer wg.Done()
		rep.Proxy, rep.CaptivePortal = auditProxyAndCaptive(ctx, opts)
	}()

	wg.Wait()

	// Cross-reference DoT/DoH reachability into DNS audit summary
	for _, p := range rep.Protocols {
		if p.Port == 853 {
			rep.DNS.DoT853Reachable = p.Status
		}
		if p.Port == 443 {
			rep.DNS.DoH443Reachable = p.Status
		}
	}
	if rep.DNS.DoT853Reachable == "" {
		rep.DNS.DoT853Reachable = "unknown"
	}
	if rep.DNS.DoH443Reachable == "" {
		rep.DNS.DoH443Reachable = "unknown"
	}

	rep.Exposure = assessExposure(rep)
	rep.Findings = buildFindings(rep)
	rep.PolicyFingerprint = ComputePolicyFingerprint(rep)
	return rep
}

func auditDNS(ctx context.Context, opts AuditorOptions) DNSAuditResult {
	res := DNSAuditResult{
		FilteringStatus: "none_observed",
		Level:           EvidenceObserved,
	}
	var suspected int
	var okCount int

	for _, dom := range opts.ApprovedDNSDomains {
		pCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
		start := time.Now()
		ips, err := opts.LookupIP(pCtx, dom)
		lat := float64(time.Since(start).Microseconds()) / 1000.0
		cancel()

		rec := DNSProbeRecord{
			Domain:    dom,
			LatencyMs: lat,
			Level:     EvidenceObserved,
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				rec.Status = "timeout"
				rec.Note = "DNS lookup timed out"
			} else {
				rec.Status = "error"
				rec.Note = privacy.SanitizeTerminal(err.Error())
			}
			res.Queries = append(res.Queries, rec)
			continue
		}

		for _, ip := range ips {
			rec.Addresses = append(rec.Addresses, ip.String())
			if isSinkholeIP(ip) {
				rec.FilteredHint = true
			}
		}
		if len(rec.Addresses) == 0 {
			rec.Status = "nxdomain"
			rec.FilteredHint = true
			rec.Level = EvidenceInferred
			rec.Note = "Empty DNS response for approved public domain"
			suspected++
		} else if rec.FilteredHint {
			rec.Status = "sinkhole_suspected"
			rec.Level = EvidenceInferred
			rec.Note = "Resolved to loopback/unspecified/private address (possible DNS sinkhole or captive redirect)"
			suspected++
		} else {
			rec.Status = "ok"
			okCount++
		}
		res.Queries = append(res.Queries, rec)
	}

	switch {
	case suspected > 0:
		res.FilteringStatus = "suspected"
		res.Level = EvidenceInferred
		res.Summary = fmt.Sprintf("Potential DNS response modification observed on %d of %d approved domain(s)", suspected, len(opts.ApprovedDNSDomains))
	case okCount == 0:
		res.FilteringStatus = "unknown"
		res.Level = EvidenceUnknown
		res.Summary = "All approved DNS probes failed or timed out; DNS filtering status unknown"
	default:
		res.Summary = fmt.Sprintf("Approved DNS lookups (%d/%d) returned public IP addresses without sinkhole indicators", okCount, len(opts.ApprovedDNSDomains))
	}
	return res
}

func isSinkholeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate()
}

func auditProtocols(ctx context.Context, opts AuditorOptions) []ProtocolProbeResult {
	out := make([]ProtocolProbeResult, len(opts.ApprovedProtocols))
	var wg sync.WaitGroup
	for i, tgt := range opts.ApprovedProtocols {
		wg.Add(1)
		go func(idx int, t ApprovedProtocolTarget) {
			defer wg.Done()
			addr := net.JoinHostPort(t.Target, fmt.Sprintf("%d", t.Port))
			pCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			defer cancel()

			start := time.Now()
			conn, err := opts.Dial(pCtx, "tcp", addr)
			lat := float64(time.Since(start).Microseconds()) / 1000.0

			res := ProtocolProbeResult{
				Name:      t.Name,
				Target:    t.Target,
				Port:      t.Port,
				Transport: "tcp",
				LatencyMs: lat,
			}
			if err == nil {
				_ = conn.Close()
				res.Status = "reachable"
				res.Level = EvidenceObserved
				res.Note = "TCP handshake succeeded"
			} else {
				var ne net.Error
				errStr := strings.ToLower(err.Error())
				switch {
				case errors.As(err, &ne) && ne.Timeout():
					res.Status = "timeout"
					res.Level = EvidenceInferred
					res.Note = "Timed out (possible firewall/egress drop or upstream outage)"
				case strings.Contains(errStr, "refused"):
					res.Status = "refused"
					res.Level = EvidenceObserved
					res.Note = "Connection actively refused (RST)"
				default:
					res.Status = "error"
					res.Level = EvidenceUnknown
					res.Note = privacy.SanitizeTerminal(err.Error())
				}
			}
			out[idx] = res
		}(i, tgt)
	}
	wg.Wait()
	return out
}

var interceptionIssuerHints = []string{
	"zscaler", "netskope", "bluecoat", "symantec", "fortinet", "fortigate",
	"palo alto", "sophos", "mcafee", "forcepoint", "barracuda", "cisco umbrella",
	"mitmproxy", "charles", "fiddler", "burp", "corporate", "internal ca", "proxy",
}

func auditTLS(ctx context.Context, opts AuditorOptions) []TLSCertAuditResult {
	out := make([]TLSCertAuditResult, len(opts.ApprovedTLSTargets))
	var wg sync.WaitGroup
	for i, target := range opts.ApprovedTLSTargets {
		wg.Add(1)
		go func(idx int, addr string) {
			defer wg.Done()
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
				addr = net.JoinHostPort(addr, "443")
			}
			pCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
			defer cancel()

			res := TLSCertAuditResult{Target: addr, Level: EvidenceObserved}
			state, err := opts.DialTLS(pCtx, addr, &tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
			})
			if err == nil {
				res.Reachable = true
				res.ChainVerified = true
				populateTLSDetails(&res, state)
				out[idx] = res
				return
			}

			// If strict verification failed, inspect unverified cert to check if an enterprise/proxy CA was presented.
			pCtx2, cancel2 := context.WithTimeout(ctx, opts.Timeout)
			defer cancel2()
			unverified, err2 := opts.DialTLS(pCtx2, addr, &tls.Config{
				ServerName:         host,
				InsecureSkipVerify: true, // #nosec G402 -- strictly read-only certificate inspection after verified handshake failed
				MinVersion:         tls.VersionTLS12,
			})
			if err2 != nil {
				res.Reachable = false
				res.Level = EvidenceUnknown
				res.Error = privacy.SanitizeTerminal(err.Error())
				res.Summary = "TLS handshake failed; certificate could not be inspected"
				out[idx] = res
				return
			}
			res.Reachable = true
			res.ChainVerified = false
			res.InterceptionSuspect = true
			res.Level = EvidenceInferred
			populateTLSDetails(&res, unverified)
			res.Summary = fmt.Sprintf("Untrusted certificate chain presented (issuer: %s); potential TLS interception or captive portal", res.Issuer)
			out[idx] = res
		}(i, target)
	}
	wg.Wait()
	return out
}

func populateTLSDetails(res *TLSCertAuditResult, state tls.ConnectionState) {
	res.TLSVersion = tlsVersionName(state.Version)
	res.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	res.ALPN = state.NegotiatedProtocol
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		res.Subject = privacy.SanitizeTerminal(leaf.Subject.CommonName)
		res.Issuer = privacy.SanitizeTerminal(leaf.Issuer.String())
		res.NotBefore = leaf.NotBefore.UTC().Format("2006-01-02")
		res.NotAfter = leaf.NotAfter.UTC().Format("2006-01-02")

		lowerIssuer := strings.ToLower(res.Issuer)
		for _, hint := range interceptionIssuerHints {
			if strings.Contains(lowerIssuer, hint) {
				res.InterceptionSuspect = true
				res.Level = EvidenceInferred
				res.Summary = fmt.Sprintf("Trusted certificate issued by %s (matches proxy/inspection CA pattern)", res.Issuer)
				return
			}
		}
		if res.ChainVerified {
			res.Summary = fmt.Sprintf("Verified %s chain issued by %s", res.TLSVersion, res.Issuer)
		}
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func auditProxyAndCaptive(ctx context.Context, opts AuditorOptions) (ProxyAuditResult, CaptivePortalResult) {
	px := ProxyAuditResult{Level: EvidenceObserved}
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"} {
		if v := strings.TrimSpace(opts.Getenv(key)); v != "" {
			px.ConfiguredEnvVars = append(px.ConfiguredEnvVars, key+"=[configured]")
		}
	}
	if opts.SysProxy != nil {
		if note := strings.TrimSpace(opts.SysProxy(ctx)); note != "" {
			px.SystemProxyNote = privacy.SanitizeTerminal(note)
		}
	}

	cp := CaptivePortalResult{
		TargetURL: opts.ApprovedHTTPCheckURL,
		Level:     EvidenceObserved,
	}
	pCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	code, hdrs, body, err := opts.HTTPGet(pCtx, opts.ApprovedHTTPCheckURL)
	if err != nil {
		cp.Level = EvidenceUnknown
		cp.Error = privacy.SanitizeTerminal(err.Error())
		cp.Summary = "Captive portal HTTP check unreachable"
	} else {
		cp.StatusCode = code
		for _, hk := range []string{"Via", "X-Cache", "X-Forwarded-For", "Proxy-Agent", "X-Squid-Error"} {
			if hv := strings.TrimSpace(hdrs.Get(hk)); hv != "" {
				px.TransparentProxy = true
				px.ObservedHeaders = append(px.ObservedHeaders, fmt.Sprintf("%s: %s", hk, privacy.SanitizeTerminal(hv)))
			}
		}
		switch {
		case code >= 300 && code < 400:
			cp.Detected = true
			cp.Level = EvidenceObserved
			cp.RedirectURL = privacy.SanitizeTerminal(hdrs.Get("Location"))
			cp.Summary = fmt.Sprintf("HTTP %d redirect observed; captive portal or policy block page likely", code)
		case code == 204:
			cp.Detected = false
			cp.Level = EvidenceObserved
			cp.Summary = "Approved HTTP 204 connectivity check returned unmodified (no captive portal observed)"
		case code == 200 && strings.Contains(opts.ApprovedHTTPCheckURL, "generate_204") && len(strings.TrimSpace(body)) > 0:
			cp.Detected = true
			cp.Level = EvidenceInferred
			cp.Summary = "Expected HTTP 204 but received 200 with response body; captive portal or transparent HTTP interception suspected"
		default:
			cp.Summary = fmt.Sprintf("HTTP check returned status %d", code)
		}
	}

	switch {
	case len(px.ConfiguredEnvVars) > 0 && px.TransparentProxy:
		px.Summary = "Local proxy environment configured AND transparent HTTP proxy headers observed"
	case len(px.ConfiguredEnvVars) > 0:
		px.Summary = fmt.Sprintf("Local proxy environment configured (%d variable(s))", len(px.ConfiguredEnvVars))
	case px.TransparentProxy:
		px.Summary = "Transparent HTTP proxy headers observed in response"
	case px.SystemProxyNote != "":
		px.Summary = px.SystemProxyNote
	default:
		px.Summary = "No local proxy environment variables or transparent HTTP proxy headers observed"
	}
	return px, cp
}

func assessExposure(rep AuditReport) ExposureAssessment {
	exp := ExposureAssessment{
		OverallPosture: "open_with_metadata_exposure",
		Level:          EvidenceObserved,
	}

	// DNS visibility
	switch {
	case rep.DNS.FilteringStatus == "suspected":
		exp.DNSVisibility = "DNS filtering or response modification suspected; local resolver behavior differs from standard resolution."
	case rep.DNS.DoT853Reachable != "reachable" && rep.DNS.DoH443Reachable != "reachable":
		exp.DNSVisibility = "Encrypted DNS ports (:853, :443) unreachable; plain UDP/53 queries remain observable on-path."
	default:
		exp.DNSVisibility = "Encrypted DNS transport reachable; plain UDP/53 queries (if used by OS) remain theoretically observable on-path."
	}

	// Transport & TLS visibility
	tlsSuspect := false
	tlsVerified := false
	for _, t := range rep.TLS {
		if t.InterceptionSuspect {
			tlsSuspect = true
		} else if t.Reachable && t.ChainVerified {
			tlsVerified = true
		}
	}
	switch {
	case tlsSuspect:
		exp.TransportVisibility = "Potential TLS interception indicators observed; an on-path middlebox may be able to inspect HTTPS payloads if its CA is trusted."
	case tlsVerified:
		exp.TransportVisibility = "Public TLS certificate chains verified; destination IPs, ports, SNI hostnames, and packet timing remain theoretically observable."
	default:
		exp.TransportVisibility = "TLS inspection status unknown (probes unreachable); connection metadata remains theoretically observable on-path."
	}

	// Intermediary status
	switch {
	case rep.CaptivePortal.Detected:
		exp.IntermediaryStatus = "Captive portal or HTTP redirection observed."
	case rep.Proxy.TransparentProxy:
		exp.IntermediaryStatus = "Transparent HTTP proxy headers observed in responses."
	case len(rep.Proxy.ConfiguredEnvVars) > 0:
		exp.IntermediaryStatus = fmt.Sprintf("Local proxy environment configured (%d variable(s)).", len(rep.Proxy.ConfiguredEnvVars))
	default:
		exp.IntermediaryStatus = "No captive portal or HTTP proxy headers observed."
	}

	// Overall posture (strictly descriptive, never claiming active logging)
	blockedProtocols := 0
	for _, p := range rep.Protocols {
		if p.Status != "reachable" {
			blockedProtocols++
		}
	}
	switch {
	case rep.CaptivePortal.Detected:
		exp.OverallPosture = "captive_portal"
		exp.Level = rep.CaptivePortal.Level
		exp.Summary = "Captive portal / HTTP redirection observed; unauthenticated traffic may be intercepted or redirected."
	case tlsSuspect || rep.Proxy.TransparentProxy:
		exp.OverallPosture = "intermediary_detected"
		exp.Level = EvidenceInferred
		exp.Summary = "Active intermediary indicators (TLS cert pattern or proxy headers) observed; payload/metadata exposure depends on local trust."
	case blockedProtocols > 0 || rep.DNS.FilteringStatus == "suspected":
		exp.OverallPosture = "restricted"
		exp.Level = EvidenceInferred
		exp.Summary = fmt.Sprintf("Selective protocol/DNS restrictions observed (%d port(s) unreachable, DNS=%s); operator retention remains unknown.", blockedProtocols, rep.DNS.FilteringStatus)
	case !tlsVerified && len(rep.Protocols) == 0:
		exp.OverallPosture = "unknown"
		exp.Level = EvidenceUnknown
		exp.Summary = "Insufficient probe responses to characterize network posture."
	default:
		exp.OverallPosture = "open_with_metadata_exposure"
		exp.Level = EvidenceTheoretical
		exp.Summary = "Approved protocols and public TLS verified; standard on-path metadata (IPs, ports, SNI, timing) remains technically visible."
	}
	return exp
}

func buildFindings(rep AuditReport) []Finding {
	var out []Finding

	// 1. DNS
	out = append(out, Finding{
		Category: "dns",
		Level:    rep.DNS.Level,
		Title:    "DNS Resolution & Filtering",
		Detail:   rep.DNS.Summary,
		Evidence: fmt.Sprintf("DoT(:853)=%s, DoH(:443)=%s", rep.DNS.DoT853Reachable, rep.DNS.DoH443Reachable),
	})

	// 2. Protocol Restrictions
	var blocked []string
	var reachable []string
	for _, p := range rep.Protocols {
		lbl := fmt.Sprintf("%s(:%d)", p.Name, p.Port)
		if p.Status == "reachable" {
			reachable = append(reachable, lbl)
		} else {
			blocked = append(blocked, fmt.Sprintf("%s=%s", lbl, p.Status))
		}
	}
	if len(blocked) > 0 {
		out = append(out, Finding{
			Category: "protocol",
			Level:    EvidenceInferred,
			Title:    "Restricted or Unreachable Protocols",
			Detail:   fmt.Sprintf("%d approved protocol check(s) did not complete: %s", len(blocked), strings.Join(blocked, ", ")),
			Evidence: "Reachable: " + strings.Join(reachable, ", "),
		})
	} else if len(reachable) > 0 {
		out = append(out, Finding{
			Category: "protocol",
			Level:    EvidenceObserved,
			Title:    "Approved Protocol Reachability",
			Detail:   "All approved standard protocol ports succeeded: " + strings.Join(reachable, ", "),
		})
	}

	// 3. TLS Inspection
	var tlsSuspect []string
	for _, t := range rep.TLS {
		if t.InterceptionSuspect {
			tlsSuspect = append(tlsSuspect, fmt.Sprintf("%s (%s)", t.Target, t.Summary))
		}
	}
	if len(tlsSuspect) > 0 {
		out = append(out, Finding{
			Category: "tls",
			Level:    EvidenceInferred,
			Title:    "Potential TLS Interception Indicators",
			Detail:   strings.Join(tlsSuspect, "; "),
		})
	} else if len(rep.TLS) > 0 {
		out = append(out, Finding{
			Category: "tls",
			Level:    EvidenceObserved,
			Title:    "TLS Certificate Integrity",
			Detail:   "Verified public certificate chains presented for approved HTTPS targets without interception indicators",
		})
	}

	// 4. Proxy & Captive Portal
	if rep.CaptivePortal.Detected {
		out = append(out, Finding{
			Category: "captive_portal",
			Level:    rep.CaptivePortal.Level,
			Title:    "Captive Portal / HTTP Redirection",
			Detail:   rep.CaptivePortal.Summary,
		})
	}
	if len(rep.Proxy.ConfiguredEnvVars) > 0 || rep.Proxy.TransparentProxy {
		out = append(out, Finding{
			Category: "proxy",
			Level:    EvidenceObserved,
			Title:    "Proxy Configuration / Headers",
			Detail:   rep.Proxy.Summary,
			Evidence: strings.Join(rep.Proxy.ObservedHeaders, "; "),
		})
	}

	// 5. Explicit Epistemic Operator Visibility Assessment (NEVER claims active logging)
	out = append(out,
		Finding{
			Category: "visibility",
			Level:    EvidenceTheoretical,
			Title:    "Theoretical On-Path Operator Visibility",
			Detail:   "Local/on-path network operators can technically observe destination IPs, ports, packet timing/sizes, TLS SNI hostnames, unencrypted HTTP/DNS payloads (if plain UDP/53 is used), and client L2 MAC addresses. Technical visibility does NOT prove that any operator is actively logging or inspecting traffic.",
		},
		Finding{
			Category: "visibility",
			Level:    EvidenceUnknown,
			Title:    "Upstream & Operator Retention Policies",
			Detail:   "Whether local routers, enterprise middleboxes, or upstream ISPs retain connection logs or DNS history cannot be determined by client-side probes and remains unknown.",
		},
	)

	return out
}

// ComputePolicyFingerprint produces a deterministic digest of observed restrictions/policies.
func ComputePolicyFingerprint(rep AuditReport) string {
	var parts []string
	parts = append(parts, "dns:"+rep.DNS.FilteringStatus)
	for _, p := range rep.Protocols {
		parts = append(parts, fmt.Sprintf("proto:%s:%d=%s", p.Name, p.Port, p.Status))
	}
	sort.Strings(parts[1:])
	for _, t := range rep.TLS {
		parts = append(parts, fmt.Sprintf("tls:%s:verified=%v:suspect=%v", t.Target, t.ChainVerified, t.InterceptionSuspect))
	}
	parts = append(parts, fmt.Sprintf("captive:%v", rep.CaptivePortal.Detected))
	parts = append(parts, fmt.Sprintf("tproxy:%v", rep.Proxy.TransparentProxy))
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:8])
}

// SanitizeAuditReport redacts sensitive identifiers before SQLite storage or export.
func SanitizeAuditReport(rep *AuditReport, p *privacy.Pseudonymizer) {
	if rep == nil || p == nil || rep.RawIdentifiers {
		return
	}
	if rep.NetworkLabel != "" {
		if strings.HasPrefix(rep.NetworkLabel, "WIRED ") {
			// Preserve interface class while redacting any SSID-like label
			rep.NetworkLabel = privacy.SanitizeTerminal(rep.NetworkLabel)
		} else {
			rep.NetworkLabel = p.SSID(rep.NetworkLabel)
		}
	}
	if rep.GatewayIP != "" {
		rep.GatewayIP = p.GatewayIP(rep.GatewayIP)
	}
	// Never retain proxy values, URLs, certificate names, or arbitrary custom hosts.
	for i := range rep.Proxy.ConfiguredEnvVars {
		key, _, _ := strings.Cut(rep.Proxy.ConfiguredEnvVars[i], "=")
		rep.Proxy.ConfiguredEnvVars[i] = privacy.SanitizeTerminal(key) + "=[redacted]"
	}
	type replacement struct{ original, redacted string }
	var replacements []replacement
	add := func(original, redacted string) {
		if original != "" && original != redacted {
			replacements = append(replacements, replacement{original, redacted})
		}
	}
	add(rep.CaptivePortal.RedirectURL, "[URL redacted]")
	add(rep.CaptivePortal.TargetURL, "[URL redacted]")
	for _, q := range rep.DNS.Queries {
		add(q.Domain, p.Hostname(q.Domain))
	}
	for _, v := range rep.Protocols {
		add(v.Target, p.Hostname(v.Target))
	}
	for _, v := range rep.TLS {
		add(v.Target, p.Hostname(v.Target))
		add(v.Subject, p.Hostname(v.Subject))
		add(v.Issuer, p.Hostname(v.Issuer))
	}
	sort.SliceStable(replacements, func(i, j int) bool { return len(replacements[i].original) > len(replacements[j].original) })
	redact := func(value string) string {
		// URL sanitization first prevents host replacement from preserving a credential or path.
		for _, r := range replacements {
			if r.redacted == "[URL redacted]" {
				value = strings.ReplaceAll(value, r.original, r.redacted)
			}
		}
		value = p.RedactText(value)
		for _, r := range replacements {
			if r.redacted != "[URL redacted]" {
				value = strings.ReplaceAll(value, r.original, r.redacted)
			}
		}
		return value
	}
	for _, f := range []*string{&rep.InterfaceName, &rep.DNS.Summary, &rep.Proxy.SystemProxyNote, &rep.Proxy.Summary,
		&rep.CaptivePortal.Summary, &rep.CaptivePortal.Error, &rep.Exposure.DNSVisibility, &rep.Exposure.TransportVisibility,
		&rep.Exposure.IntermediaryStatus, &rep.Exposure.Summary} {
		*f = redact(*f)
	}
	for _, f := range []*string{&rep.CaptivePortal.TargetURL, &rep.CaptivePortal.RedirectURL} {
		if *f != "" {
			*f = "[URL redacted]"
		}
	}
	for i := range rep.DNS.Queries {
		q := &rep.DNS.Queries[i]
		q.Domain = p.Hostname(q.Domain)
		for j, a := range q.Addresses {
			q.Addresses[j] = p.LocalIP(a)
		}
		q.Note = redact(q.Note)
	}
	for i := range rep.Protocols {
		v := &rep.Protocols[i]
		v.Target = p.Hostname(v.Target)
		v.Note = redact(v.Note)
	}
	for i := range rep.TLS {
		v := &rep.TLS[i]
		v.Target = p.Hostname(v.Target)
		v.Subject = p.Hostname(v.Subject)
		v.Issuer = p.Hostname(v.Issuer)
		v.Summary = redact(v.Summary)
		v.Error = redact(v.Error)
	}
	for i := range rep.Proxy.ObservedHeaders {
		key, _, _ := strings.Cut(rep.Proxy.ObservedHeaders[i], ":")
		rep.Proxy.ObservedHeaders[i] = privacy.SanitizeTerminal(key) + ": [observed]"
	}
	for i := range rep.Findings {
		rep.Findings[i].Detail = redact(rep.Findings[i].Detail)
		rep.Findings[i].Evidence = redact(rep.Findings[i].Evidence)
	}
}

// CompareAudits highlights policy differences between two audits (e.g. across networks or over time).
func CompareAudits(a, b AuditReport) []string {
	var diffs []string
	if a.PolicyFingerprint == b.PolicyFingerprint {
		return []string{fmt.Sprintf("No policy changes detected (fingerprint %s unchanged).", b.PolicyFingerprint)}
	}
	if a.Exposure.OverallPosture != "" && b.Exposure.OverallPosture != "" && a.Exposure.OverallPosture != b.Exposure.OverallPosture {
		diffs = append(diffs, fmt.Sprintf("Privacy exposure posture changed: %s -> %s", a.Exposure.OverallPosture, b.Exposure.OverallPosture))
	}
	if a.DNS.FilteringStatus != b.DNS.FilteringStatus {
		diffs = append(diffs, fmt.Sprintf("DNS filtering changed: %s -> %s", a.DNS.FilteringStatus, b.DNS.FilteringStatus))
	}
	if a.CaptivePortal.Detected != b.CaptivePortal.Detected {
		diffs = append(diffs, fmt.Sprintf("Captive portal changed: %v -> %v", a.CaptivePortal.Detected, b.CaptivePortal.Detected))
	}
	if a.Proxy.TransparentProxy != b.Proxy.TransparentProxy {
		diffs = append(diffs, fmt.Sprintf("Transparent HTTP proxy changed: %v -> %v", a.Proxy.TransparentProxy, b.Proxy.TransparentProxy))
	}
	pb := map[string]string{}
	for _, p := range b.Protocols {
		pb[fmt.Sprintf("%s:%d", p.Name, p.Port)] = p.Status
	}
	for _, p := range a.Protocols {
		k := fmt.Sprintf("%s:%d", p.Name, p.Port)
		if sb, ok := pb[k]; ok && sb != p.Status {
			diffs = append(diffs, fmt.Sprintf("Protocol %s changed: %s -> %s", k, p.Status, sb))
		}
	}
	tb := map[string]bool{}
	for _, t := range b.TLS {
		tb[t.Target] = t.InterceptionSuspect
	}
	for _, t := range a.TLS {
		if sb, ok := tb[t.Target]; ok && sb != t.InterceptionSuspect {
			diffs = append(diffs, fmt.Sprintf("TLS inspection suspect for %s changed: %v -> %v", t.Target, t.InterceptionSuspect, sb))
		}
	}
	if len(diffs) == 0 {
		diffs = append(diffs, fmt.Sprintf("Policy fingerprint shifted (%s -> %s).", a.PolicyFingerprint, b.PolicyFingerprint))
	}
	return diffs
}
