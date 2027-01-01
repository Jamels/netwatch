package diagnostics

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func runTest(t *testing.T, e Engine, raw string, expected int, ctx context.Context) Session {
	t.Helper()
	p, err := ParseTarget(raw)
	if err != nil {
		t.Fatal(err)
	}
	p.Expected = expected
	plan := Plan{Mode: "Trace connection", Targets: []Target{p}, Timeout: 3 * time.Second}
	if e.proxy == nil {
		e.proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	}
	return e.Run(ctx, plan, NewSession("test", plan, nil), func(Event) {}, func(Session) {})
}

func at(t *testing.T, s Session, stage string) Probe {
	t.Helper()
	for _, p := range s.Probes {
		if p.Stage == stage {
			return p
		}
	}
	t.Fatalf("%s not found in %+v", stage, s.Probes)
	return Probe{}
}

func TestCancelDirectTLSHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	target, err := ParseTarget("https://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	plan := Plan{Mode: "Trace connection", Targets: []Target{target}, Timeout: time.Second}
	e := Engine{proxy: func(*http.Request) (*url.URL, error) { return nil, nil }}
	s := e.Run(ctx, plan, NewSession("test", plan, nil), func(event Event) {
		if event.Probe.Stage == "TLS" && event.Probe.Status == Running {
			cancel()
		}
	}, func(Session) {})
	p := at(t, s, "TLS")
	if !s.Partial || p.Status != Canceled || p.Category != "canceled" || p.Limitation != "" {
		t.Fatalf("want canceled TLS without a route limitation in the partial recording; got partial=%v %+v", s.Partial, p)
	}
	if p := at(t, s, "HTTP"); p.Status != Skipped {
		t.Fatalf("HTTP never started, got %+v", p)
	}
}

func TestHTTPMeasurements(t *testing.T) {
	var requests atomic.Int32
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("method = %s", r.Method)
		}
		requests.Add(1)
		switch r.URL.Path {
		case "/denied":
			w.WriteHeader(403)
		case "/redirect":
			w.Header().Set("Location", "https://never.example/")
			w.WriteHeader(302)
		case "/moved":
			w.Header().Set("Location", "/next")
			w.WriteHeader(http.StatusMovedPermanently)
		default:
			w.WriteHeader(204)
		}
	}))
	defer h.Close()
	for _, v := range []struct {
		path     string
		expected int
		want     Status
		code     int
	}{{"/", 204, Pass, 204}, {"/", 200, Inconclusive, 204}, {"/denied", 403, Denied, 403}, {"/redirect", 0, Inconclusive, 302}, {"/moved", 301, Pass, 301}} {
		before := requests.Load()
		s := runTest(t, Engine{}, h.URL+v.path, v.expected, context.Background())
		got := at(t, s, "HTTP")
		if got.Status != v.want || got.HTTPStatus != v.code || got.Elapsed == nil || requests.Load() != before+1 {
			t.Fatalf("%+v, requests %d", got, requests.Load())
		}
		if v.want == Denied && !strings.Contains(got.Limitation, "source is unconfirmed") {
			t.Fatal(got)
		}
		if at(t, s, "DNS").Elapsed != nil {
			t.Fatal("IP literals cannot synthesize DNS timing")
		}
	}
}

func TestResolverOutcomes(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer h.Close()
	raw := strings.Replace(h.URL, "127.0.0.1", "target.test", 1)
	e := Engine{lookup: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}
	s := runTest(t, e, raw, 0, context.Background())
	if at(t, s, "DNS").Status != Pass || at(t, s, "HTTP").Status != Pass {
		t.Fatal(s.Probes)
	}
	e.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "private.local", IsNotFound: true}
	}
	s = runTest(t, e, raw, 0, context.Background())
	if p := at(t, s, "DNS"); p.Category != "dns_error" || strings.Contains(p.Observation, "private.local") {
		t.Fatal(p)
	}
	if at(t, s, "TCP").Status != Skipped {
		t.Fatal(s.Probes)
	}
}

func TestRefusalTimeoutAndCancellation(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	raw := "http://" + l.Addr().String()
	l.Close()
	s := runTest(t, Engine{}, raw, 0, context.Background())
	if p := at(t, s, "TCP"); p.Category != "refused" {
		t.Fatal(p)
	}
	e := Engine{lookup: func(ctx context.Context, _ string) ([]netip.Addr, error) { <-ctx.Done(); return nil, ctx.Err() }}
	s = runTest(t, e, "target.test", 0, context.Background())
	if p := at(t, s, "DNS"); p.Status != Timeout || !strings.Contains(p.Limitation, "does not establish") {
		t.Fatal(p)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.lookup = func(ctx context.Context, _ string) ([]netip.Addr, error) { cancel(); return nil, ctx.Err() }
	s = runTest(t, e, "target.test", 0, ctx)
	if p := at(t, s, "DNS"); p.Status != Canceled || !s.Partial {
		t.Fatalf("%+v / partial %t", p, s.Partial)
	}
}

func TestTLSVerification(t *testing.T) {
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer h.Close()
	roots := x509.NewCertPool()
	roots.AddCert(h.Certificate())
	e := Engine{roots: roots}
	s := runTest(t, e, h.URL, 0, context.Background())
	if p := at(t, s, "TLS"); p.Status != Pass || p.Trust != "validated" || len(p.Chain) == 0 {
		t.Fatal(p)
	}
	s = runTest(t, Engine{roots: x509.NewCertPool()}, h.URL, 0, context.Background())
	if p := at(t, s, "TLS"); p.Category != "certificate_validation" || len(p.Chain) == 0 {
		t.Fatal(p)
	}
	if p := at(t, s, "TLS"); p.TLSVersion != "" || p.ALPN != "" {
		t.Fatalf("failed handshake must not record TLS version %q or ALPN %q", p.TLSVersion, p.ALPN)
	}
	e.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	s = runTest(t, e, strings.Replace(h.URL, "127.0.0.1", "mismatch.test", 1), 0, context.Background())
	if p := at(t, s, "TLS"); p.Category != "certificate_hostname" || p.Hostname != "failed" {
		t.Fatal(p)
	}
	if at(t, s, "HTTP").Status != Skipped {
		t.Fatal(s.Probes)
	}
}

func TestProxyOriginTimingUnavailable(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Hostname() != "target.test" {
			t.Errorf("proxy did not receive absolute target: %v", r.URL)
		}
		w.WriteHeader(403)
	}))
	defer h.Close()
	proxy, _ := url.Parse(h.URL)
	e := Engine{proxy: func(*http.Request) (*url.URL, error) { return proxy, nil }, lookup: func(context.Context, string) ([]netip.Addr, error) {
		t.Error("origin lookup should not run")
		return nil, nil
	}}
	s := runTest(t, e, "http://target.test", 0, context.Background())
	for _, stage := range []string{"DNS", "TCP"} {
		if p := at(t, s, stage); p.Status != Unavailable || p.Elapsed != nil {
			t.Fatal(p)
		}
	}
	if at(t, s, "HTTP").Status != Denied {
		t.Fatal(s.Probes)
	}
	proxy.User = url.UserPassword("private", "secret")
	s = runTest(t, e, "http://target.test", 0, context.Background())
	if at(t, s, "Route").Status != Unavailable {
		t.Fatal(s.Probes)
	}
}

func TestHTTPSProxyDistinguishesOriginCertificate(t *testing.T) {
	var proxy *httptest.Server
	proxy = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "origin.test:443" {
			t.Errorf("unexpected request: %s %s", r.Method, r.Host)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		if err := rw.Flush(); err != nil {
			t.Error(err)
			return
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		origin := tls.Server(conn, &tls.Config{Certificates: proxy.TLS.Certificates})
		_ = origin.Handshake()
	}))
	proxy.StartTLS()
	defer proxy.Close()
	u, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	e := Engine{roots: x509.NewCertPool(), proxy: func(*http.Request) (*url.URL, error) { return u, nil }}
	beforeConnect := runTest(t, e, "https://origin.test", 0, context.Background())
	if p := at(t, beforeConnect, "TLS"); p.Status != Unavailable || len(p.Chain) != 0 {
		t.Fatalf("proxy-only TLS failure must not be attributed to origin: %+v", p)
	}
	e.roots.AddCert(proxy.Certificate())
	afterConnect := runTest(t, e, "https://origin.test", 0, context.Background())
	if p := at(t, afterConnect, "TLS"); p.Status != Fail || p.Category != "certificate_hostname" || len(p.Chain) == 0 {
		t.Fatalf("missing origin certificate validation evidence: %+v", p)
	}
}

func TestExpiredCertificateNotRetried(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("HTTP contacted despite expired certificate") }))
	h.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}}
	h.StartTLS()
	defer h.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	s := runTest(t, Engine{roots: roots}, h.URL, 0, context.Background())
	if p := at(t, s, "TLS"); p.Category != "certificate_validity" || p.Trust != "failed" || len(p.Chain) != 1 {
		t.Fatal(p)
	}
	if at(t, s, "HTTP").Status != Skipped {
		t.Fatal(s.Probes)
	}
}

func TestTargetValidation(t *testing.T) {
	for _, raw := range []string{"file:///tmp/a", "https://user:password@example.com", "https://example.com/?token=x", "https://example.com/#secret", "example.com:0", "example.com:", "bad host", "-host", "http://[::1]bad", "http://example.com/\x1b[32m"} {
		if _, err := ParseTarget(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, raw := range []string{"example.com", "https://example.com:8443/check", "::1", "http://127.0.0.1:80/"} {
		if _, err := ParseTarget(raw); err != nil {
			t.Errorf("rejected %q: %v", raw, err)
		}
	}
}
