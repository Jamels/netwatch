package diagnostics

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Engine struct {
	roots        *x509.CertPool
	lookup       func(context.Context, string) ([]netip.Addr, error)
	proxy        func(*http.Request) (*url.URL, error)
	surveyDial   func(context.Context, string, string) (net.Conn, error)
	surveyH3Port string
}

type Event struct {
	Probe     Probe
	Completed bool
}

func (e Engine) Run(ctx context.Context, plan Plan, s Session, emit func(Event), checkpoint func(Session)) Session {
	network := networkContext(ctx)
	s.Network = &network
	if plan.Mode == SurveyMode {
		return e.runSurvey(ctx, plan, s, emit, checkpoint)
	}
	if plan.Timeout <= 0 {
		plan.Timeout = 5 * time.Second
	}
	add := func(p Probe) {
		s.Probes = append(s.Probes, p)
		emit(Event{p, true})
		checkpoint(s)
	}
	if plan.Local {
		for _, p := range local(ctx) {
			add(p)
		}
	}
	for i, target := range plan.Targets {
		if ctx.Err() != nil {
			break
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodHead, target.URL.String(), nil)
		var proxy *url.URL
		var err error
		if e.proxy != nil {
			proxy, err = e.proxy(req)
		} else {
			proxy, err = configuredProxy(req)
		}
		route := "Direct (system routing)"
		if err != nil || proxy != nil && (proxy.User != nil || (proxy.Scheme != "http" && proxy.Scheme != "https") || proxy.Hostname() == "") {
			s.Routes = append(s.Routes, "Unavailable")
			add(Probe{Endpoint: i + 1, Stage: "Route", Status: Unavailable, Observation: "Configured route cannot be used safely", Source: "Proxy configuration", Limitation: "No direct fallback was attempted. Authenticated, PAC and unsupported proxy types are not used."})
			skipStages(i+1, target, add, "TCP", "TLS", "HTTP")
			continue
		}
		if proxy != nil {
			route = "Configured HTTP(S) proxy"
		}
		s.Routes = append(s.Routes, route)
		e.trace(ctx, req, target, i+1, plan.Timeout, proxy, emit, add)
	}
	s.Partial = ctx.Err() != nil
	now := time.Now().UTC()
	s.Completed = &now
	s.Findings = Findings(s.Probes)
	checkpoint(s)
	return s
}

func (e Engine) trace(ctx context.Context, req *http.Request, target Target, index int, timeout time.Duration, proxy *url.URL, emit func(Event), add func(Probe)) {
	result := func(stage string, status Status, observation, source, limitation string) Probe {
		return Probe{Endpoint: index, Stage: stage, Status: status, Observation: observation, Source: source, Limitation: limitation}
	}
	begin := func(stage string) time.Time {
		emit(Event{Probe: result(stage, Running, "", "", "")})
		return time.Now()
	}
	resolved := []netip.Addr(nil)
	var conn net.Conn
	if proxy != nil {
		add(result("DNS", Unavailable, "Destination DNS timing was not observed", "Configured proxy", "The proxy may resolve the destination."))
		add(result("TCP", Unavailable, "Destination TCP timing was not observed", "Configured proxy", "A client-to-proxy connection is not a measurement of origin TCP."))
	} else {
		host := target.URL.Hostname()
		if ip, err := netip.ParseAddr(host); err == nil {
			resolved = []netip.Addr{ip}
			add(result("DNS", Skipped, "IP literal; DNS not required", "Target configuration", ""))
		} else {
			start := begin("DNS")
			dctx, cancel := context.WithTimeout(ctx, timeout)
			var err error
			if e.lookup == nil {
				resolved, err = net.DefaultResolver.LookupNetIP(dctx, "ip", host)
			} else {
				resolved, err = e.lookup(dctx, host)
			}
			if err == nil && len(resolved) == 0 {
				err = errors.New("no addresses")
			}
			cancel()
			p := measured(result("DNS", Pass, fmt.Sprintf("System resolver returned %d address(es)", len(resolved)), "System resolver", ""), start, err)
			ips := make([]string, 0, len(resolved))
			for _, ip := range resolved {
				ips = append(ips, ip.String())
			}
			p.Detail = strings.Join(ips, ", ")
			add(p)
			if err != nil {
				skipStages(index, target, add, "TCP", "TLS", "HTTP")
				return
			}
		}
		start := begin("TCP")
		dctx, cancel := context.WithTimeout(ctx, timeout)
		dialer := net.Dialer{FallbackDelay: -1}
		var err error
		for _, ip := range resolved {
			conn, err = dialer.DialContext(dctx, "tcp", net.JoinHostPort(ip.String(), target.URL.Port()))
			if err == nil || dctx.Err() != nil {
				break
			}
		}
		cancel()
		p := measured(result("TCP", Pass, "Connected to destination", "TCP connect", "Addresses were tried in resolver order within one stage timeout."), start, err)
		if conn != nil {
			p.Detail = conn.RemoteAddr().String()
		}
		add(p)
		if err != nil {
			skipStages(index, target, add, "TLS", "HTTP")
			return
		}
		defer conn.Close()
	}

	var mu sync.Mutex
	var tlsStart, httpStart time.Time
	var tlsProbe *Probe
	closed := false
	originTLS := proxy == nil
	onTLS := func(cs tls.ConnectionState, err error) {
		mu.Lock()
		defer mu.Unlock()
		if closed || !originTLS {
			return
		}
		p := measured(result("TLS", Pass, "TLS negotiated; system trust and hostname validated", "Go TLS verifier", "Certificate changes alone do not establish interception."), tlsStart, err)
		certs := cs.PeerCertificates
		p.Trust, p.Hostname = "not established", "not established"
		if err == nil {
			p.TLSVersion, p.ALPN = tls.VersionName(cs.Version), cs.NegotiatedProtocol
			p.Trust, p.Hostname = "validated", "validated"
		}
		var v *tls.CertificateVerificationError
		if errors.As(err, &v) {
			p.Category, p.Observation, p.Trust = "certificate_validation", "Certificate validation failed", "failed"
			certs = v.UnverifiedCertificates
			var mismatch x509.HostnameError
			var invalid x509.CertificateInvalidError
			if errors.As(err, &mismatch) {
				p.Category, p.Observation, p.Hostname = "certificate_hostname", "Certificate does not match the target hostname", "failed"
			} else if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
				p.Category, p.Observation = "certificate_validity", "Certificate is outside its validity dates"
			}
		}
		p.Chain = certificateEvidence(certs)
		tlsProbe = &p
		add(p)
	}
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxy), DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout,
		TLSClientConfig: &tls.Config{RootCAs: e.roots},
		DialContext:     (&net.Dialer{Timeout: timeout}).DialContext,
	}
	defer tr.CloseIdleConnections()
	tr.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, response *http.Response) error {
		mu.Lock()
		defer mu.Unlock()
		if !closed && response.StatusCode == http.StatusOK {
			originTLS = true
		}
		return nil
	}
	if conn != nil {
		tr.DialContext = func(context.Context, string, string) (net.Conn, error) { return conn, nil }
	}
	tlsApplicable := target.URL.Scheme == "https"
	if !tlsApplicable {
		add(result("TLS", Skipped, "Plain HTTP; TLS not applicable", "Target configuration", ""))
	}
	hooks := &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			mu.Lock()
			defer mu.Unlock()
			if closed {
				return
			}
			httpStart = begin("HTTP")
		},
	}
	if tlsApplicable {
		hooks.TLSHandshakeStart = func() {
			mu.Lock()
			defer mu.Unlock()
			if !closed && originTLS {
				tlsStart = begin("TLS")
			}
		}
		hooks.TLSHandshakeDone = onTLS
	}
	total := 2 * timeout
	if proxy != nil {
		total += 2 * timeout
		emit(Event{Probe: result("HTTP", Running, "Connecting through configured proxy", "", "")})
	}
	hctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	req = req.WithContext(httptrace.WithClientTrace(hctx, hooks))
	resp, err := tr.RoundTrip(req)
	if resp != nil {
		defer resp.Body.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	closed = true
	tlsCanceled := false
	if tlsApplicable && tlsProbe == nil {
		p := result("TLS", Unavailable, "Separate origin TLS handshake timing not available", "HTTP transport", "Proxy negotiation or proxy TLS could not be isolated.")
		if !tlsStart.IsZero() && errors.Is(err, context.Canceled) {
			p = measured(result("TLS", Canceled, "", "Go TLS verifier", ""), tlsStart, err)
			tlsCanceled = true
		} else if resp != nil && resp.TLS != nil {
			p.Status, p.Observation = Pass, "TLS negotiated and validated; separate timing unavailable"
			p.TLSVersion, p.ALPN = tls.VersionName(resp.TLS.Version), resp.TLS.NegotiatedProtocol
			p.Trust, p.Hostname = "validated", "validated"
			p.Chain = certificateEvidence(resp.TLS.PeerCertificates)
		}
		add(p)
	}
	if httpStart.IsZero() {
		if proxy == nil || tlsProbe != nil || tlsCanceled {
			skipStages(index, target, add, "HTTP")
			return
		}
		p := measured(result("HTTP", Inconclusive, "The configured proxy did not yield an HTTP response", "HTTP transport", "Proxy setup and destination failure cannot be separated."), time.Time{}, err)
		add(p)
		return
	}
	p := measured(result("HTTP", Pass, "", "HTTP response", "HEAD only; redirects are not followed."), httpStart, err)
	if resp != nil {
		p.HTTPStatus = resp.StatusCode
		p.Observation = fmt.Sprintf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
		switch {
		case resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 407 || resp.StatusCode == 451:
			p.Status, p.Category, p.Limitation = Denied, "http_denial", "An origin server or intermediary may have produced this response; the source is unconfirmed."
		case target.Expected != 0:
			if resp.StatusCode != target.Expected {
				p.Status, p.Category, p.Limitation = Inconclusive, "unexpected_response", fmt.Sprintf("Expected HTTP %d; this does not establish the cause or prove a captive portal.", target.Expected)
			}
		case resp.StatusCode >= 400:
			p.Status, p.Category = Fail, "http_error"
		case resp.StatusCode >= 300:
			p.Status, p.Category = Inconclusive, "http_redirect"
		}
	}
	add(p)
}

func certificateEvidence(certs []*x509.Certificate) []Cert {
	out := make([]Cert, 0, min(12, len(certs)))
	for _, c := range certs[:min(12, len(certs))] {
		names := append([]string(nil), c.DNSNames...)
		for _, ip := range c.IPAddresses {
			names = append(names, ip.String())
		}
		if len(names) > 32 {
			names = names[:32]
		}
		for i, n := range names {
			names[i] = Clean(n, 253)
		}
		out = append(out, Cert{Clean(c.Subject.String(), 512), Clean(c.Issuer.String(), 512), names, c.NotBefore, c.NotAfter, fmt.Sprintf("%x", sha256.Sum256(c.Raw))})
	}
	return out
}

func skipStages(index int, target Target, add func(Probe), stages ...string) {
	for _, name := range stages {
		msg := "An earlier stage did not complete"
		if name == "TLS" && target.URL.Scheme == "http" {
			msg = "Plain HTTP; TLS not applicable"
		}
		add(Probe{Endpoint: index, Stage: name, Status: Skipped, Observation: msg, Source: "Probe sequence"})
	}
}

func measured(p Probe, start time.Time, err error) Probe {
	if !start.IsZero() {
		elapsed := time.Since(start)
		p.Elapsed = &elapsed
	}
	if err == nil {
		return p
	}
	p.Status, p.Category, p.Observation = Fail, "operation_failed", "Operation failed without a more specific observation"
	var netErr net.Error
	var dns *net.DNSError
	switch {
	case errors.Is(err, context.Canceled):
		p.Status, p.Category, p.Observation = Canceled, "canceled", "Canceled before completion"
		p.Limitation = ""
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout():
		p.Status, p.Category, p.Observation = Timeout, "timeout", "Probe timed out"
		p.Limitation = "A timeout does not establish intentional filtering."
	case errors.Is(err, syscall.ECONNREFUSED):
		p.Category, p.Observation = "refused", "Connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		p.Category, p.Observation = "reset", "Connection reset"
	case errors.As(err, &dns):
		p.Category, p.Observation = "dns_error", "System resolver did not return an address"
	case p.Stage == "TLS":
		p.Category, p.Observation = "tls_handshake", "TLS handshake failed"
	}
	return p
}
