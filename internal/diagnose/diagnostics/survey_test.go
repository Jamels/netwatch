package diagnostics

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func surveyFixture(t *testing.T, raw string, tests ...string) Plan {
	t.Helper()
	p, err := makeSurvey(surveyProfile{Version: 1, Name: "Fixture", Timeout: 1, Endpoints: []surveyEndpoint{{URL: raw, Tests: tests}}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func runSurveyFixture(t *testing.T, ctx context.Context, engine Engine, plan Plan) Session {
	t.Helper()
	engine.proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	return engine.Run(ctx, plan, NewSession("fixture", plan, nil), func(Event) {}, func(Session) {})
}

func TestSurveyNetworkOutcomes(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("received %s, want HEAD", r.Method)
		}
		if r.URL.Path == "/denied" {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(204)
	}))
	defer h.Close()
	for _, tc := range []struct{ path, want string }{{"/ok", Available}, {"/denied", ExplicitDenied}} {
		s := runSurveyFixture(t, t.Context(), Engine{}, surveyFixture(t, h.URL+tc.path, "http"))
		if len(s.Probes) != 1 || s.Probes[0].Outcome != tc.want || s.Partial {
			t.Fatalf("HTTP %s: %+v", tc.path, s)
		}
	}
	for _, tc := range []struct {
		name, want string
		err        error
	}{{"ICMP unreachable", Unreachable, syscall.EHOSTUNREACH}, {"reset", Unreachable, syscall.ECONNRESET}, {"generic", Indeterminate, errors.New("fixture error")}} {
		t.Run(tc.name, func(t *testing.T) {
			e := Engine{surveyDial: func(context.Context, string, string) (net.Conn, error) { return nil, tc.err }}
			s := runSurveyFixture(t, t.Context(), e, surveyFixture(t, h.URL, "ipv4", "ipv6"))
			if len(s.Probes) != 2 || s.Probes[0].Outcome != tc.want || s.Probes[1].Outcome != Unsupported {
				t.Fatalf("outcomes: %+v", s.Probes)
			}
		})
	}
	e := Engine{lookup: func(context.Context, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{IsNotFound: true}
	}}
	s := runSurveyFixture(t, t.Context(), e, surveyFixture(t, "https://fixture.invalid", "dns"))
	if len(s.Probes) != 1 || s.Probes[0].Outcome != Indeterminate {
		t.Fatalf("ordinary DNS not-found must not be called denial: %+v", s.Probes)
	}
}

func TestSurveyCountsCompletedAndMissingChecks(t *testing.T) {
	s := Session{
		Partial:      true,
		SurveyChecks: make([]SurveyCheck, 4),
		Probes:       []Probe{{Outcome: Available}, {Outcome: TimedOut}, {Status: Canceled, Outcome: Indeterminate}},
	}
	if got := surveySummary(s); got != "1 available; 1 timed out; 2 not completed. Can't determine what is filtering. The survey is incomplete." {
		t.Fatal(got)
	}
}

func TestSurveyUntrustedCertificateIsInconclusive(t *testing.T) {
	h := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer h.Close()
	s := runSurveyFixture(t, t.Context(), Engine{roots: x509.NewCertPool()}, surveyFixture(t, h.URL, "tls_validation"))
	if p := s.Probes[0]; p.Outcome != Indeterminate || p.Trust != "failed" || len(p.Chain) == 0 || p.Observation != "Certificate chain did not link to a trusted issuer" {
		t.Fatalf("%+v", p)
	}
}

func TestSurveyHTTPSNegotiatesHTTP2(t *testing.T) {
	h := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			w.WriteHeader(http.StatusHTTPVersionNotSupported)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	h.EnableHTTP2 = true
	h.StartTLS()
	defer h.Close()
	roots := x509.NewCertPool()
	roots.AddCert(h.Certificate())
	s := runSurveyFixture(t, t.Context(), Engine{roots: roots}, surveyFixture(t, h.URL, "https"))
	if p := s.Probes[0]; p.Outcome != Available || p.HTTPStatus != http.StatusNoContent {
		t.Fatalf("HTTPS survey did not negotiate HTTP/2: %+v", p)
	}
}

func TestSurveyHTTPSProxyUsesHTTP11ForCONNECT(t *testing.T) {
	h := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 || r.Method != http.MethodConnect || r.Host != "fixture.invalid:443" {
			t.Errorf("unexpected proxy request: %s %s %s", r.Proto, r.Method, r.Host)
		}
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	h.EnableHTTP2 = true
	h.StartTLS()
	defer h.Close()
	roots := x509.NewCertPool()
	roots.AddCert(h.Certificate())
	proxy, err := url.Parse(h.URL)
	if err != nil {
		t.Fatal(err)
	}
	e := Engine{roots: roots, proxy: func(*http.Request) (*url.URL, error) { return proxy, nil }}
	plan := surveyFixture(t, "https://fixture.invalid", "https")
	s := e.Run(t.Context(), plan, NewSession("fixture", plan, nil), func(Event) {}, func(Session) {})
	if p := s.Probes[0]; p.Outcome != ExplicitDenied || p.ConnectStatus != http.StatusProxyAuthRequired {
		t.Fatalf("HTTPS proxy did not receive HTTP/1.1 CONNECT: %+v", p)
	}
}

func TestSurveyTLSIdentifiesFailingProxyHop(t *testing.T) {
	var h *httptest.Server
	h = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "fixture.invalid:443" {
			t.Errorf("unexpected proxy request: %s %s", r.Method, r.Host)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if _, err := rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			t.Error(err)
			return
		}
		if err := rw.Flush(); err != nil {
			t.Error(err)
			return
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		origin := tls.Server(conn, &tls.Config{Certificates: h.TLS.Certificates})
		_ = origin.Handshake()
	}))
	defer h.Close()
	roots := x509.NewCertPool()
	roots.AddCert(h.Certificate())
	for _, tc := range []struct {
		name, proxyURL, source, observation string
	}{
		{"proxy", "https://fixture.invalid", "Proxy TLS verifier", "Certificate does not match the configured proxy hostname"},
		{"origin", h.URL, "Go TLS verifier", "Certificate does not match the target hostname"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxy, err := url.Parse(tc.proxyURL)
			if err != nil {
				t.Fatal(err)
			}
			e := Engine{
				roots: roots, proxy: func(*http.Request) (*url.URL, error) { return proxy, nil },
				surveyDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, h.Listener.Addr().String())
				},
			}
			plan := surveyFixture(t, "https://fixture.invalid", "https")
			s := e.Run(t.Context(), plan, NewSession("fixture", plan, nil), func(Event) {}, func(Session) {})
			if p := s.Probes[0]; p.Outcome != Indeterminate || p.Source != tc.source || p.Observation != tc.observation ||
				p.Trust != "failed" || p.Hostname != "failed" || len(p.Chain) != 1 {
				t.Fatalf("incorrect TLS attribution: %+v", p)
			}
		})
	}
}

func TestSurveyFamilyTriesRemainingAddresses(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer h.Close()
	_, port, err := net.SplitHostPort(h.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	e := Engine{
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}, nil
		},
		surveyDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == net.JoinHostPort("127.0.0.2", port) {
				return nil, syscall.ECONNREFUSED
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	s := runSurveyFixture(t, t.Context(), e, surveyFixture(t, "http://fixture.invalid:"+port, "ipv4"))
	if p := s.Probes[0]; p.Outcome != Available {
		t.Fatalf("second IPv4 address was reachable: %+v", p)
	}
}

func TestSurveyFamilyAggregatesAddressOutcomes(t *testing.T) {
	refused, timedOut := error(syscall.ECONNREFUSED), error(context.DeadlineExceeded)
	for _, tc := range []struct {
		name     string
		failures []error
		want     string
		evidence []string
	}{
		{"refusal then timeout", []error{refused, timedOut}, Indeterminate, []string{"Address 1: Connection refused", "Address 2: Probe timed out"}},
		{"timeout then refusal", []error{timedOut, refused}, Indeterminate, []string{"Address 1: Probe timed out", "Address 2: Connection refused"}},
		{"all refusals", []error{refused, refused}, Unreachable, nil},
		{"all timeouts", []error{timedOut, timedOut}, TimedOut, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			e := Engine{
				lookup: func(context.Context, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}, nil
				},
				surveyDial: func(ctx context.Context, _, _ string) (net.Conn, error) {
					err := tc.failures[calls]
					calls++
					if err == timedOut {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return nil, err
				},
			}
			plan := surveyFixture(t, "https://fixture.invalid", "ipv4")
			s := runSurveyFixture(t, t.Context(), e, plan)
			p := s.Probes[0]
			if calls != 2 || p.Outcome != tc.want {
				t.Fatalf("got %q after %d attempts, expected %q after two attempts: %s", p.Outcome, calls, tc.want, p.Observation)
			}
			for _, want := range tc.evidence {
				if !strings.Contains(p.Observation, want) {
					t.Errorf("missing %q in %q", want, p.Observation)
				}
			}
		})
	}
}

func TestSurveyWebSocketAndIPv6(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/socket" || r.Header.Get("Sec-WebSocket-Version") != "13" || !headerToken(r.Header.Values("Connection"), "upgrade") {
			t.Errorf("invalid Upgrade request: %s %s %v", r.Method, r.URL, r.Header)
		}
		if r.Host == "" || r.Header.Get("Upgrade") != "websocket" {
			t.Error("missing Host or Upgrade header")
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		w.Header().Set("Sec-WebSocket-Accept", base64.StdEncoding.EncodeToString(digest[:]))
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "websocket")
		w.WriteHeader(101)
	}))
	defer h.Close()
	s := runSurveyFixture(t, t.Context(), Engine{}, surveyFixture(t, "ws"+strings.TrimPrefix(h.URL, "http")+"/socket", "websocket"))
	if len(s.Probes) != 1 || s.Probes[0].Outcome != Available {
		t.Fatalf("Upgrade: %+v", s.Probes)
	}
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("loopback IPv6 unavailable: %v", err)
	}
	defer listener.Close()
	e := Engine{surveyDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp6" || addr != listener.Addr().String() {
			t.Errorf("unexpected traffic: %s %s", network, addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	s = runSurveyFixture(t, t.Context(), e, surveyFixture(t, "https://"+listener.Addr().String(), "ipv6"))
	if len(s.Probes) != 1 || s.Probes[0].Outcome != Available {
		t.Fatalf("IPv6: %+v", s.Probes)
	}
}

func TestSurveyHTTP3DistinguishesDNSTimeout(t *testing.T) {
	e := Engine{lookup: func(context.Context, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{IsTimeout: true}
	}}
	s := runSurveyFixture(t, t.Context(), e, surveyFixture(t, "https://fixture.invalid", "http3"))
	if p := s.Probes[0]; p.Outcome != TimedOut || !strings.Contains(p.Observation, "DNS") || strings.Contains(p.Interpretation, "may be blocked") {
		t.Fatalf("DNS timed out before any QUIC traffic: %+v", p)
	}
}

func TestSurveyHTTP3SuccessTimeoutAndCancellation(t *testing.T) {
	tcp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3="other.invalid:9443"; ma=60`)
		w.WriteHeader(204)
	}))
	defer tcp.Close()
	roots := x509.NewCertPool()
	roots.AddCert(tcp.Certificate())
	listen := func(t *testing.T) *net.UDPConn {
		t.Helper()
		packet, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { packet.Close() })
		return packet
	}
	server := &http3.Server{TLSConfig: &tls.Config{Certificates: tcp.TLS.Certificates}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stall" {
			<-r.Context().Done()
			return
		}
		if r.Method != http.MethodHead || r.URL.Path != "/health" || r.ProtoMajor != 3 {
			t.Errorf("unexpected QUIC request: %s %s %s", r.Proto, r.Method, r.URL.Path)
		}
		w.WriteHeader(204)
	})}
	packet := listen(t)
	done := make(chan error, 1)
	go func() { done <- server.Serve(packet) }()
	defer func() { server.Close(); <-done }()
	plan := surveyFixture(t, "https://127.0.0.1/health", "http3", "https")
	host := tcp.Listener.Addr().String()
	e := Engine{roots: roots, surveyDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, host)
	}}
	_, e.surveyH3Port, _ = net.SplitHostPort(packet.LocalAddr().String())
	s := runSurveyFixture(t, t.Context(), e, plan)
	if len(s.Probes) != 2 || s.Probes[1].Outcome != Available || s.Probes[1].HTTPStatus != 204 || s.Probes[1].AltSvcH3 != "advertised" {
		t.Fatalf("real HTTP/3: %+v", s.Probes)
	}
	t.Run("HEAD stalls after verified handshake", func(t *testing.T) {
		plan := surveyFixture(t, "https://127.0.0.1/stall", "http3")
		s := runSurveyFixture(t, t.Context(), e, plan)
		p := s.Probes[0]
		if p.Outcome != TimedOut || p.HTTPStatus != 0 || !strings.Contains(p.Observation, "Verified QUIC handshake") {
			t.Fatalf("expected a HEAD timeout after a verified handshake: %+v", p)
		}
	})
	sink := listen(t)
	_, e.surveyH3Port, _ = net.SplitHostPort(sink.LocalAddr().String())
	s = runSurveyFixture(t, t.Context(), e, plan)
	if len(s.Probes) != 2 || s.Probes[1].Outcome != TimedOut || !strings.Contains(s.Probes[1].Interpretation, "HTTPS over TCP: available") {
		t.Fatalf("silent UDP: %+v", s.Probes)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	plan = surveyFixture(t, "https://127.0.0.1", "http3")
	sink = listen(t)
	_, e.surveyH3Port, _ = net.SplitHostPort(sink.LocalAddr().String())
	sink.SetReadDeadline(time.Now().Add(time.Second))
	go func() {
		buf := make([]byte, 1600)
		if _, err := sink.Read(buf); err == nil {
			cancel()
		}
	}()
	s = runSurveyFixture(t, ctx, e, plan)
	if len(s.Probes) != 1 || s.Probes[0].Status != Canceled || !s.Partial {
		t.Fatalf("canceled handshake: %+v", s)
	}
}
