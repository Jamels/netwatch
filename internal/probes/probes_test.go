package probes

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

func TestParsePingLinesLinuxAndMacOS(t *testing.T) {
	tests := []struct {
		line        string
		wantReply   bool
		wantTimeout bool
		wantRTT     float64
	}{
		{"64 bytes from 192.168.0.1: icmp_seq=1 ttl=64 time=0.430 ms", true, false, 0.430},
		{"64 bytes from 1.1.1.1: icmp_seq=4 ttl=59 time=12.9 ms", true, false, 12.9},
		{"no answer yet for icmp_seq=2", false, true, 0},
		{"Request timeout for icmp_seq 3", false, true, 0},
		{"PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.", false, false, 0},
	}

	for _, tc := range tests {
		rtt, reply, to := ParsePingLine(tc.line)
		if reply != tc.wantReply || to != tc.wantTimeout {
			t.Fatalf("line %q: got reply=%v timeout=%v, want %v/%v", tc.line, reply, to, tc.wantReply, tc.wantTimeout)
		}
		if reply && rtt != tc.wantRTT {
			t.Fatalf("line %q: got rtt=%.3f, want %.3f", tc.line, rtt, tc.wantRTT)
		}
	}
}

func TestTCPProberLocalListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	p := NewTCPProber(port)
	defer p.Close()

	m := p.Probe(context.Background(), "127.0.0.1", 500*time.Millisecond)
	if m.Status != network.StatusOK || m.Source != "tcp-connect" || m.Value < 0 {
		t.Fatalf("expected valid tcp-connect metric, got %+v", m)
	}
}

func TestDNSProberLocalhost(t *testing.T) {
	p := NewDNSProber()
	m := p.Probe(context.Background(), "localhost", 500*time.Millisecond)
	if m.Status != network.StatusOK || m.Value < 0 {
		t.Fatalf("expected localhost DNS resolution OK, got %+v", m)
	}
}

func TestPublicIPProberTestServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.42\n"))
	}))
	defer srv.Close()

	p := NewPublicIPProber()
	m := p.Probe(context.Background(), srv.URL, time.Second)
	if m.Status != network.StatusOK || m.Value != "203.0.113.42" {
		t.Fatalf("expected 203.0.113.42, got %+v", m)
	}
}

func TestParseIperf3JSON(t *testing.T) {
	sample := []byte(`{
		"end": {
			"sum_received": {
				"bits_per_second": 482500000.0
			}
		}
	}`)
	mbps, err := ParseIperf3JSON(sample)
	if err != nil {
		t.Fatal(err)
	}
	if mbps != 482.5 {
		t.Fatalf("expected 482.5 Mbps, got %.2f", mbps)
	}
}

func TestLiveAutoProberOnVM(t *testing.T) {
	p := NewLatencyProber("auto", 500*time.Millisecond, 443)
	defer p.Close()

	capInfo := p.Capability()
	if !capInfo.Supported {
		t.Skipf("no supported latency probe on host: %s", capInfo.Reason)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	m1 := p.Probe(ctx, "192.168.0.1", 800*time.Millisecond)
	if m1.Status != network.StatusOK || m1.Value <= 0 {
		t.Fatalf("expected real latency > 0 ms to 192.168.0.1, got %+v", m1)
	}
	m2 := p.Probe(ctx, "192.168.0.1", 800*time.Millisecond)
	if m2.Status != network.StatusOK || m2.Value <= 0 {
		t.Fatalf("expected second sample from persistent worker to succeed, got %+v", m2)
	}
}
