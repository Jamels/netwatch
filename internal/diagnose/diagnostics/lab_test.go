package diagnostics

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestLoopbackLabDNSAndClosedPort(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buf[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			q := query.Questions[0]
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true}, Questions: query.Questions}
			switch q.Name.String() {
			case "sinkhole.test.":
				if q.Type == dnsmessage.TypeA {
					reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{0, 0, 0, 0}}}}
				}
			default:
				reply.RCode = dnsmessage.RCodeNameError
			}
			if data, err := reply.Pack(); err == nil {
				_, _ = server.WriteTo(data, from)
			}
		}
	}()
	defer func() { server.Close(); <-done }()
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", server.LocalAddr().String())
	}}
	for _, tc := range []struct{ host, observation string }{
		{"sinkhole.test.", "non-public address"},
		{"missing.test.", "not found"},
	} {
		e := Engine{lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return resolver.LookupNetIP(ctx, "ip", host)
		}}
		s := runSurveyFixture(t, t.Context(), e, surveyFixture(t, "https://"+tc.host, "dns"))
		if p := s.Probes[0]; p.Outcome != Indeterminate || !strings.Contains(p.Observation, tc.observation) {
			t.Fatalf("%s: %+v", tc.host, p)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := "http://" + listener.Addr().String()
	listener.Close()
	s := runSurveyFixture(t, t.Context(), Engine{}, surveyFixture(t, target, "http", "ipv4"))
	for _, p := range s.Probes {
		if p.Outcome != Unreachable || p.Source != "TCP connect" || p.Observation != "Connection refused" {
			t.Errorf("%s: %+v", p.Stage, p)
		}
	}
}
