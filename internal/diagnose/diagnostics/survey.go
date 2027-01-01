package diagnostics

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	Available      = "available"
	ExplicitDenied = "explicitly denied"
	Unreachable    = "unreachable"
	TimedOut       = "timed out"
	Unsupported    = "unsupported"
	Indeterminate  = "inconclusive"

	proxyTLSVerifier = "Proxy TLS verifier"
)

func surveyResult(p Probe, outcome, evidence, interpretation string) Probe {
	p.Outcome, p.Observation, p.Interpretation = outcome, evidence, interpretation
	switch outcome {
	case Available:
		p.Status = Pass
	case ExplicitDenied:
		p.Status = Denied
	case Unreachable:
		p.Status = Fail
	case TimedOut:
		p.Status = Timeout
	case Unsupported:
		p.Status = Unavailable
	default:
		p.Status = Inconclusive
	}
	return p
}

func surveySummary(s Session) string {
	counts := map[string]int{}
	incomplete := len(s.SurveyChecks) - len(s.Probes)
	for _, p := range s.Probes {
		if p.Status == Canceled {
			incomplete++
		} else {
			counts[p.Outcome]++
		}
	}
	var totals []string
	for _, outcome := range []string{Available, ExplicitDenied, Unreachable, TimedOut, Unsupported, Indeterminate} {
		if n := counts[outcome]; n != 0 {
			totals = append(totals, fmt.Sprintf("%d %s", n, outcome))
		}
	}
	if incomplete > 0 {
		totals = append(totals, fmt.Sprintf("%d not completed", incomplete))
	}
	summary := strings.Join(totals, "; ")
	verdict := "Can't determine what is filtering. The observations do not establish a cause."
	switch {
	case s.Partial:
		verdict = "Can't determine what is filtering. The survey is incomplete."
	case len(s.Probes) > 0 && counts[Available] == len(s.Probes):
		verdict = "No filtering evidence found for the listed tests."
	}
	if summary != "" {
		return summary + ". " + verdict
	}
	return verdict
}

func (e Engine) runSurvey(ctx context.Context, plan Plan, s Session, emit func(Event), checkpoint func(Session)) Session {
	https := map[int]Probe{}
	for _, check := range plan.Survey {
		if ctx.Err() != nil {
			break
		}
		p := Probe{Endpoint: check.Endpoint, Stage: check.Test, Status: Running}
		emit(Event{Probe: p})
		start := time.Now()
		tctx, cancel := context.WithTimeout(ctx, plan.Timeout)
		p = e.surveyProbe(tctx, plan.Targets[check.Endpoint-1], p, https[check.Endpoint])
		cancel()
		elapsed := time.Since(start)
		p.Elapsed = &elapsed
		if check.Test == "https" {
			https[check.Endpoint] = p
		}
		s.Probes = append(s.Probes, p)
		emit(Event{p, true})
		checkpoint(s)
	}
	s.Partial = ctx.Err() != nil || len(s.Probes) != len(plan.Survey)
	now := time.Now().UTC()
	s.Completed = &now
	s.SurveySummary = surveySummary(s)
	checkpoint(s)
	return s
}

func (e Engine) surveyRoute(req *http.Request) (*url.URL, error) {
	if e.proxy != nil {
		return e.proxy(req)
	}
	return configuredProxy(req)
}

func (e Engine) surveyResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	if e.lookup != nil {
		return e.lookup(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func (e Engine) surveyConnect(ctx context.Context, network, addr string) (net.Conn, error) {
	if e.surveyDial != nil {
		return e.surveyDial(ctx, network, addr)
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func surveyError(ctx context.Context, p Probe, err error) Probe {
	var ne net.Error
	var verify *tls.CertificateVerificationError
	var dns *net.DNSError
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		p = surveyResult(p, Indeterminate, "Canceled before completion", "No completed observation.")
		p.Status = Canceled
		return p
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return surveyResult(p, TimedOut, "Probe timed out", "Silence does not establish intentional blocking.")
	case errors.As(err, &verify):
		p.Chain = certificateEvidence(verify.UnverifiedCertificates)
		p.Trust = "failed"
		evidence := "TLS certificate validation failed"
		var hostname x509.HostnameError
		var invalid x509.CertificateInvalidError
		var unknown x509.UnknownAuthorityError
		switch {
		case errors.As(err, &hostname):
			p.Hostname, evidence = "failed", "Certificate does not match the target hostname"
			if p.Source == proxyTLSVerifier {
				evidence = "Certificate does not match the configured proxy hostname"
			}
		case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
			evidence = "Certificate is outside its validity dates"
		case errors.As(err, &unknown):
			evidence = "Certificate chain did not link to a trusted issuer"
		}
		return surveyResult(p, Indeterminate, evidence, "A trust or identity failure is not evidence of interception on its own.")
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		evidence := "Connection refused"
		if errors.Is(err, syscall.ECONNRESET) {
			evidence = "Connection reset"
		}
		return surveyResult(p, Unreachable, evidence, "The connection failed; this does not establish intentional blocking.")
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.As(err, &dns) && dns.IsNotFound:
		return surveyResult(p, Unreachable, "No route or destination address", "The destination could not be reached; the cause is unknown.")
	default:
		return surveyResult(p, Indeterminate, "Protocol or connection error", "The error does not establish the cause.")
	}
}

func (e Engine) surveyProbe(ctx context.Context, target Target, p, https Probe) Probe {
	u := *target.URL
	host := u.Hostname()
	if p.Stage == "dns" {
		p.Source = "System resolver"
		if _, err := netip.ParseAddr(host); err == nil {
			return surveyResult(p, Unsupported, "Destination is an IP literal", "No name lookup applies.")
		}
		ips, err := e.surveyResolve(ctx, host)
		if err != nil {
			var dns *net.DNSError
			if errors.As(err, &dns) && dns.IsNotFound {
				return surveyResult(p, Indeterminate, "System resolver reported name or address not found", "Filtering and an ordinary missing name cannot be distinguished.")
			}
			return surveyError(ctx, p, err)
		}
		for _, ip := range ips {
			if ip.IsUnspecified() || ip.IsPrivate() || ip.IsLoopback() {
				return surveyResult(p, Indeterminate, "Resolver returned an unspecified or non-public address", "This can be a legitimate private answer or a DNS override.")
			}
		}
		if len(ips) == 0 {
			return surveyResult(p, Indeterminate, "System resolver returned no addresses", "The cause is unknown.")
		}
		return surveyResult(p, Available, fmt.Sprintf("System resolver returned %d addresses", len(ips)), "Name resolution succeeded.")
	}
	if u.Scheme == "ws" {
		u.Scheme = "http"
	} else if u.Scheme == "wss" {
		u.Scheme = "https"
	}
	method := http.MethodHead
	if p.Stage == "websocket" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return surveyError(ctx, p, err)
	}
	proxy, routeErr := e.surveyRoute(req)
	if routeErr != nil || proxy != nil && (proxy.User != nil || proxy.Hostname() == "" || proxy.Scheme != "http" && proxy.Scheme != "https") {
		return surveyResult(p, Unsupported, "Configured route cannot be used safely", "No direct fallback was attempted.")
	}
	if p.Stage == "proxy" {
		p.Source = "System proxy configuration"
		if proxy == nil {
			return surveyResult(p, Available, "No proxy selected by system routing", "No configured proxy selected for this destination.")
		}
		return surveyResult(p, Available, "Configured HTTP(S) proxy selected", "Configuration only; this does not test proxy reachability.")
	}
	directOnly := p.Stage == "ipv4" || p.Stage == "ipv6" || p.Stage == "http3" || p.Stage == "tls_validation"
	if directOnly && proxy != nil {
		return surveyResult(p, Unsupported, "Selected proxy cannot carry this test", "No direct fallback was attempted.")
	}
	switch p.Stage {
	case "ipv4", "ipv6":
		p.Source = "TCP connect"
		ips, err := e.surveyResolve(ctx, host)
		var dns *net.DNSError
		if err != nil && !(errors.As(err, &dns) && dns.IsNotFound) {
			return surveyError(ctx, p, err)
		}
		v6 := p.Stage == "ipv6"
		network, family := "tcp4", "IPv4"
		if v6 {
			network, family = "tcp6", "IPv6"
		}
		addresses := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			ip = ip.Unmap()
			if ip.Is6() == v6 {
				addresses = append(addresses, ip)
			}
		}
		if len(addresses) == 0 {
			return surveyResult(p, Unsupported, "No "+family+" address for destination", "This address family could not be tested.")
		}
		var failure Probe
		var evidence []string
		mixed := false
		for i, ip := range addresses {
			if errors.Is(ctx.Err(), context.Canceled) {
				return surveyError(ctx, p, ctx.Err())
			}
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				for j := i; j < len(addresses); j++ {
					evidence = append(evidence, fmt.Sprintf("Address %d: not attempted before timeout", j+1))
				}
				return surveyResult(p, Indeterminate, strings.Join(evidence, "; "), "The probe deadline prevented testing every address.")
			}
			attempt := ctx
			cancel := func() {}
			if deadline, ok := ctx.Deadline(); ok && i+1 < len(addresses) {
				attempt, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addresses)-i))
			}
			conn, err := e.surveyConnect(attempt, network, net.JoinHostPort(ip.String(), u.Port()))
			next := surveyError(attempt, p, err)
			cancel()
			if err == nil {
				conn.Close()
				return surveyResult(p, Available, family+" TCP connection established", "One address in this family accepted the connection.")
			}
			if errors.Is(ctx.Err(), context.Canceled) {
				return surveyError(ctx, p, err)
			}
			if v6 && next.Outcome != TimedOut && (errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EAFNOSUPPORT)) {
				next = surveyResult(p, Unsupported, "No usable IPv6 route", "The probe cannot assess remote IPv6 access.")
			}
			evidence = append(evidence, fmt.Sprintf("Address %d: %s", i+1, next.Observation))
			if failure.Outcome == "" {
				failure = next
			} else if next.Outcome != failure.Outcome {
				mixed = true
			}
		}
		if mixed {
			return surveyResult(p, Indeterminate, strings.Join(evidence, "; "), "No "+family+" address accepted the connection; failures differed.")
		}
		if len(evidence) > 1 {
			failure.Observation = strings.Join(evidence, "; ")
		}
		return failure
	case "tls_validation":
		p.Source = "TCP connect"
		conn, err := e.surveyConnect(ctx, "tcp", u.Host)
		if err != nil {
			return surveyError(ctx, p, err)
		}
		defer conn.Close()
		p.Source = "Go TLS verifier"
		client := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: e.roots})
		if err := client.HandshakeContext(ctx); err != nil {
			return surveyError(ctx, p, err)
		}
		state := client.ConnectionState()
		p.TLSVersion, p.ALPN = tls.VersionName(state.Version), state.NegotiatedProtocol
		p.Trust, p.Hostname, p.Chain = "validated", "validated", certificateEvidence(state.PeerCertificates)
		return surveyResult(p, Available, "Certificate chain and hostname validated", "Trust was established using the configured trust store.")
	case "http3":
		return e.surveyHTTP3(ctx, req, p, https)
	default:
		return e.surveyHTTP(req, target.Expected, proxy, p)
	}
}

func (e Engine) surveyHTTP(req *http.Request, expected int, proxy *url.URL, p Probe) Probe {
	ctx := req.Context()
	// The transport sends HTTP/1.1 CONNECT even when the proxy hop uses TLS.
	allowHTTP2 := p.Stage != "websocket" && (proxy == nil || proxy.Scheme != "https")
	tr := &http.Transport{
		DialContext: e.surveyConnect, TLSClientConfig: &tls.Config{RootCAs: e.roots},
		DisableKeepAlives: p.Stage != "websocket", ForceAttemptHTTP2: allowHTTP2,
	}
	var tunnelEstablished atomic.Bool
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
		tr.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
			if resp.StatusCode != http.StatusOK {
				return surveyConnectError(resp.StatusCode)
			}
			tunnelEstablished.Store(true)
			return nil
		}
	}
	defer tr.CloseIdleConnections()
	var accept string
	p.Source = "HTTP transport"
	if p.Stage == "websocket" {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return surveyError(ctx, p, err)
		}
		key := base64.StdEncoding.EncodeToString(nonce[:])
		digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept = base64.StdEncoding.EncodeToString(digest[:])
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Key", key)
		req.Header.Set("Sec-WebSocket-Version", "13")
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		var code surveyConnectError
		if errors.As(err, &code) {
			p.ConnectStatus, p.Source = int(code), "Proxy CONNECT response"
			outcome := Indeterminate
			if code == 403 || code == 407 {
				outcome = ExplicitDenied
			}
			return surveyResult(p, outcome, fmt.Sprintf("Proxy CONNECT returned HTTP %d", code), "The configured proxy did not establish a tunnel; no direct fallback was attempted.")
		}
		var dns *net.DNSError
		var op *net.OpError
		var verify *tls.CertificateVerificationError
		switch {
		case errors.As(err, &dns):
			p.Source = "System resolver"
		case errors.As(err, &op) && op.Op == "dial":
			p.Source = "TCP connect"
		case errors.As(err, &verify):
			p.Source = "Go TLS verifier"
			if proxy != nil && proxy.Scheme == "https" && !tunnelEstablished.Load() {
				p.Source = proxyTLSVerifier
			}
		}
		return surveyError(ctx, p, err)
	}
	defer resp.Body.Close()
	p.Source = "HTTP response"
	if p.Stage == "websocket" {
		p.Source = "WebSocket Upgrade response"
	}
	p.HTTPStatus = resp.StatusCode
	evidence := fmt.Sprintf("HTTP %d", resp.StatusCode)
	if p.Stage == "https" {
		p.AltSvcH3 = "not advertised"
		for _, value := range resp.Header.Values("Alt-Svc") {
			for _, entry := range strings.Split(value, ",") {
				if protocol, _, ok := strings.Cut(entry, "="); ok && strings.TrimSpace(protocol) == "h3" {
					p.AltSvcH3 = "advertised"
				}
			}
		}
		evidence += "; HTTP/3 " + p.AltSvcH3 + " via Alt-Svc"
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 407 || resp.StatusCode == 451 {
		return surveyResult(p, ExplicitDenied, evidence, "HTTP access denied; the response source can be the application or an intermediary.")
	}
	if accept != "" {
		if resp.StatusCode == 101 && strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") &&
			headerToken(resp.Header.Values("Connection"), "upgrade") && resp.Header.Get("Sec-WebSocket-Accept") == accept {
			return surveyResult(p, Available, evidence+"; valid WebSocket Upgrade", "No application frames were sent.")
		}
		return surveyResult(p, Indeterminate, evidence+"; no valid WebSocket Upgrade", "The application or an intermediary may not support this Upgrade.")
	}
	if p.Stage != "app_endpoint" {
		expected = 0
	}
	if expected != 0 && expected == resp.StatusCode || expected == 0 && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return surveyResult(p, Available, evidence, "The single HEAD request succeeded; this does not test full application functionality.")
	}
	if expected != 0 {
		evidence += fmt.Sprintf("; expected HTTP %d", expected)
	}
	return surveyResult(p, Indeterminate, evidence, "Unexpected response; redirects are not followed and the response does not establish the cause.")
}

type surveyConnectError int

func (e surveyConnectError) Error() string { return fmt.Sprintf("proxy CONNECT returned HTTP %d", e) }

func headerToken(values []string, token string) bool {
	for _, value := range values {
		for _, v := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(v), token) {
				return true
			}
		}
	}
	return false
}

func (e Engine) surveyHTTP3(ctx context.Context, req *http.Request, p, https Probe) Probe {
	p.Source = "QUIC/HTTP/3"
	p.AltSvcH3 = https.AltSvcH3
	if p.AltSvcH3 == "" {
		p.AltSvcH3 = "not measured"
	}
	req = req.Clone(ctx)
	if e.surveyH3Port != "" {
		req.URL.Host = net.JoinHostPort(req.URL.Hostname(), e.surveyH3Port)
	}
	ips, err := e.surveyResolve(ctx, req.URL.Hostname())
	if err != nil {
		p.Source = "System resolver"
		p = surveyError(ctx, p, err)
		if p.Outcome == TimedOut {
			p.Observation = "DNS lookup timed out"
			p.Interpretation = "DNS did not complete; UDP 443/QUIC was not tested."
		}
		return p
	}
	if len(ips) == 0 {
		p.Source = "System resolver"
		return surveyResult(p, Unreachable, "No destination address", "DNS returned no address; UDP 443/QUIC was not tested.")
	}
	var connected atomic.Bool
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: e.roots},
		Dial: func(ctx context.Context, addr string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			conn, err := quic.DialAddr(ctx, net.JoinHostPort(ips[0].String(), port), tlsConf, conf)
			connected.Store(err == nil)
			return conn, err
		},
	}
	defer tr.Close()
	resp, err := tr.RoundTrip(req)
	if err == nil {
		resp.Body.Close()
		p.HTTPStatus = resp.StatusCode
		return surveyResult(p, Available, fmt.Sprintf("Verified QUIC handshake; HTTP %d", resp.StatusCode), "UDP 443 carried an HTTP/3 response; the HTTP status does not establish access policy.")
	}
	if ctx.Err() == context.Canceled {
		return surveyError(ctx, p, err)
	}
	if connected.Load() {
		p = surveyError(ctx, p, err)
		outcome, evidence := Indeterminate, "Verified QUIC handshake; no HTTP/3 response"
		if p.Outcome == TimedOut {
			outcome, evidence = TimedOut, "Verified QUIC handshake; HTTP/3 HEAD timed out"
		}
		return surveyResult(p, outcome, evidence, "UDP 443 carried QUIC; the HEAD request did not complete.")
	}
	p = surveyError(ctx, p, err)
	if p.Status == Canceled {
		return p
	}
	switch {
	case p.Outcome == TimedOut:
		tcp := https.Outcome
		if tcp == "" {
			tcp = "not measured"
		}
		p.Interpretation = "UDP 443/QUIC may be blocked or dropped; HTTPS over TCP: " + tcp + "."
	case p.Outcome == Unreachable:
		p = surveyResult(p, Unreachable, "UDP 443 connection or reachability error", "QUIC could not reach the destination; the error does not identify a policy.")
	case p.AltSvcH3 != "advertised" && p.Trust == "":
		p = surveyResult(p, Indeterminate, "No verified QUIC handshake; no HTTP/3 advertisement observed", "The service may not support HTTP/3; the cause is unknown.")
	}
	return p
}
