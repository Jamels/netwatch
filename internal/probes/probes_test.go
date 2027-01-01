package probes

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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

func TestAutoProberCapability(t *testing.T) {
	p := NewLatencyProber("auto", time.Second, 443)
	defer p.Close()
	cap := p.Capability()
	// Capability selection depends on the OS, but does not need a remote host.
	if cap.Supported {
		if cap.Mode != "icmp" && cap.Mode != "ping" {
			t.Fatalf("unexpected automatic backend: %+v", cap)
		}
		if cap.Source == "" {
			t.Fatal("supported backend has no provenance")
		}
	} else {
		m := p.Probe(context.Background(), "127.0.0.1", time.Second)
		if m.Status != network.StatusPermissionDenied || m.Reason == "" {
			t.Fatalf("unsupported backend did not report its limitation: %+v", m)
		}
	}
}

func TestPersistentPingWorkerFixture(t *testing.T) {
	// Feed deterministic parsed samples to the same worker that Probe consumes.
	// No system ping process or network is needed.
	const target = "127.0.0.1"
	w := &pingWorker{target: target, notifyCh: make(chan struct{})}
	p := &PersistentPingProber{pingBin: "fixture", interval: time.Minute, workers: map[string]*pingWorker{target: w}}
	first := time.Now()
	w.publish(pingSample{rttMs: 0.43, at: first})
	m := p.Probe(context.Background(), target, time.Second)
	if m.Status != network.StatusOK || m.Value != 0.43 || m.Source != "icmp-ping" {
		t.Fatalf("first sample: %+v", m)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m = p.Probe(ctx, target, time.Second)
	if m.Status != network.StatusTimeout || m.Reason != "cancelled" {
		t.Fatalf("consumed sample replayed: %+v", m)
	}

	w.publish(pingSample{rttMs: 0.71, at: time.Now()})
	m = p.Probe(context.Background(), target, time.Second)
	if m.Status != network.StatusOK || m.Value != 0.71 || m.Source != "icmp-ping" {
		t.Fatalf("second sample: %+v", m)
	}
	if p.workers[target] != w {
		t.Fatal("persistent worker was replaced")
	}
	w.publish(pingSample{timedOut: true, errMsg: "request timed out", at: time.Now()})
	m = p.Probe(context.Background(), target, time.Second)
	if m.Status != network.StatusTimeout || m.Reason != "request timed out" {
		t.Fatalf("timeout was not preserved: %+v", m)
	}
}

func TestLiveAutoProberOnVM(t *testing.T) {
	target := os.Getenv("NETWATCH_SMOKE_TARGET")
	if os.Getenv("NETWATCH_LIVE_SMOKE") != "1" || target == "" {
		t.Skip("set NETWATCH_LIVE_SMOKE=1 and NETWATCH_SMOKE_TARGET to an authorised endpoint")
	}
	testAutoProber(t, target)
}

func testAutoProber(t *testing.T, target string) {
	t.Helper()
	p := NewLatencyProber("auto", 200*time.Millisecond, 443)
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	capInfo := p.Capability()
	if !capInfo.Supported {
		m := p.Probe(ctx, target, time.Second)
		if m.Status != network.StatusPermissionDenied || m.Reason == "" {
			t.Fatalf("unsupported backend did not report its limitation: %+v", m)
		}
		return
	}
	for i := range 2 {
		m := p.Probe(ctx, target, 2*time.Second)
		if m.Status != network.StatusOK || m.Value < 0 || m.Source != capInfo.Source {
			t.Fatalf("expected measured latency sample %d, got %+v", i+1, m)
		}
	}
}
