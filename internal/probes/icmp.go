package probes

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/Jamels/netwatch/internal/network"
)

// ProbeCapability describes how latency probes run on this system.
type ProbeCapability struct {
	Mode      string `json:"mode"`
	Source    string `json:"source"`
	Supported bool   `json:"supported"`
	Reason    string `json:"reason,omitempty"`
}

// LatencyProber measures round-trip latency to an IP or host target.
type LatencyProber interface {
	Probe(ctx context.Context, target string, timeout time.Duration) network.FloatMetric
	Capability() ProbeCapability
	Close() error
}

// NewLatencyProber selects the appropriate prober according to mode ("auto", "icmp", "ping", "tcp").
func NewLatencyProber(mode string, interval time.Duration, tcpPort int) LatencyProber {
	if interval <= 0 {
		interval = time.Second
	}
	if tcpPort <= 0 {
		tcpPort = 443
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "tcp":
		return NewTCPProber(tcpPort)
	case "icmp":
		return NewNativeICMPProber()
	case "ping":
		return NewPersistentPingProber(interval)
	default:
		native := NewNativeICMPProber()
		if native.Capability().Supported {
			return native
		}
		_ = native.Close()
		pingProber := NewPersistentPingProber(interval)
		if pingProber.Capability().Supported {
			return pingProber
		}
		_ = pingProber.Close()
		return &unavailableProber{
			cap: ProbeCapability{
				Mode:      "auto",
				Source:    "none",
				Supported: false,
				Reason:    "ICMP sockets not permitted and system 'ping' binary not found; configure --probe-mode tcp for TCP connect timing",
			},
		}
	}
}

type unavailableProber struct {
	cap ProbeCapability
}

func (u *unavailableProber) Probe(_ context.Context, _ string, _ time.Duration) network.FloatMetric {
	return network.MissingFloat("ms", u.cap.Source, network.StatusPermissionDenied, u.cap.Reason, time.Now())
}
func (u *unavailableProber) Capability() ProbeCapability { return u.cap }
func (u *unavailableProber) Close() error                { return nil }

// --- Native Go ICMP Prober ---

type NativeICMPProber struct {
	seq       atomic.Uint32
	network4  string
	network6  string
	source    string
	supported bool
	reason    string
}

func NewNativeICMPProber() *NativeICMPProber {
	p := &NativeICMPProber{}
	if conn, err := icmp.ListenPacket("udp4", "0.0.0.0"); err == nil {
		_ = conn.Close()
		p.network4 = "udp4"
		p.network6 = "udp6"
		p.source = "icmp-dgram"
		p.supported = true
		return p
	}
	if conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
		_ = conn.Close()
		p.network4 = "ip4:icmp"
		p.network6 = "ip6:ipv6-icmp"
		p.source = "icmp-raw"
		p.supported = true
		return p
	} else {
		p.source = "icmp-unavailable"
		p.supported = false
		p.reason = fmt.Sprintf("native ICMP socket denied (%v)", err)
	}
	return p
}

func (p *NativeICMPProber) Capability() ProbeCapability {
	return ProbeCapability{
		Mode:      "icmp",
		Source:    p.source,
		Supported: p.supported,
		Reason:    p.reason,
	}
}

func (p *NativeICMPProber) Close() error { return nil }

func (p *NativeICMPProber) Probe(ctx context.Context, target string, timeout time.Duration) network.FloatMetric {
	ts := time.Now()
	if !p.supported {
		return network.MissingFloat("ms", p.source, network.StatusPermissionDenied, p.reason, ts)
	}
	ip, isV6, err := resolveTargetIP(ctx, target, timeout)
	if err != nil {
		return network.MissingFloat("ms", p.source, network.StatusError, err.Error(), ts)
	}

	netw := p.network4
	listenAddr := "0.0.0.0"
	var dst net.Addr = &net.UDPAddr{IP: ip}
	proto := ipv4.ICMPTypeEcho
	protoNum := 1
	if isV6 {
		netw = p.network6
		listenAddr = "::"
		protoNum = 58
		if strings.HasPrefix(netw, "ip6") {
			dst = &net.IPAddr{IP: ip}
		}
	} else if strings.HasPrefix(netw, "ip4") {
		dst = &net.IPAddr{IP: ip}
	}

	conn, err := icmp.ListenPacket(netw, listenAddr)
	if err != nil {
		if isPermErr(err) {
			return network.MissingFloat("ms", p.source, network.StatusPermissionDenied, err.Error(), ts)
		}
		return network.MissingFloat("ms", p.source, network.StatusError, err.Error(), ts)
	}
	defer conn.Close()

	id := os.Getpid() & 0xffff
	seq := int(p.seq.Add(1) & 0xffff)

	var reqType icmp.Type = proto
	if isV6 {
		reqType = ipv6.ICMPTypeEchoRequest
	}
	msg := icmp.Message{
		Type: reqType,
		Code: 0,
		Body: &icmp.Echo{
			ID:   id,
			Seq:  seq,
			Data: []byte("NETWATCH"),
		},
	}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return network.MissingFloat("ms", p.source, network.StatusError, err.Error(), ts)
	}

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	start := time.Now()
	if _, err := conn.WriteTo(wb, dst); err != nil {
		if isNetworkDownErr(err) {
			return network.MissingFloat("ms", p.source, network.StatusTimeout, err.Error(), ts)
		}
		return network.MissingFloat("ms", p.source, network.StatusError, err.Error(), ts)
	}

	rb := make([]byte, 1500)
	for {
		n, _, err := conn.ReadFrom(rb)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return network.MissingFloat("ms", p.source, network.StatusTimeout, "request timed out", time.Now())
			}
			if ctx.Err() != nil {
				return network.MissingFloat("ms", p.source, network.StatusTimeout, "cancelled", time.Now())
			}
			return network.MissingFloat("ms", p.source, network.StatusError, err.Error(), time.Now())
		}
		rm, err := icmp.ParseMessage(protoNum, rb[:n])
		if err != nil {
			continue
		}
		echo, ok := rm.Body.(*icmp.Echo)
		if !ok {
			continue
		}
		if (!isV6 && rm.Type == ipv4.ICMPTypeEchoReply) || (isV6 && rm.Type == ipv6.ICMPTypeEchoReply) {
			if (netw == "udp4" || netw == "udp6" || echo.ID == id) && echo.Seq == seq {
				rttMs := float64(time.Since(start).Microseconds()) / 1000.0
				return network.OKFloat(rttMs, "ms", p.source, time.Now())
			}
		}
	}
}

// --- Persistent Streaming Ping Prober ---

type pingSample struct {
	seq      uint64
	rttMs    float64
	timedOut bool
	errMsg   string
	at       time.Time
}

type pingWorker struct {
	target   string
	interval time.Duration
	cancel   context.CancelFunc
	done     chan struct{}

	mu       sync.Mutex
	seq      uint64
	consumed uint64
	latest   pingSample
	notifyCh chan struct{}
	exited   bool
	exitErr  string
}

// PersistentPingProber runs one long-lived streaming system `ping` process per target
// rather than spawning a subprocess on every tick.
type PersistentPingProber struct {
	pingBin  string
	ping6Bin string
	interval time.Duration

	mu      sync.Mutex
	workers map[string]*pingWorker
	closed  bool
}

func NewPersistentPingProber(interval time.Duration) *PersistentPingProber {
	if interval <= 0 {
		interval = time.Second
	}
	bin, _ := exec.LookPath("ping")
	bin6, _ := exec.LookPath("ping6")
	return &PersistentPingProber{
		pingBin:  bin,
		ping6Bin: bin6,
		interval: interval,
		workers:  make(map[string]*pingWorker),
	}
}

func (p *PersistentPingProber) Capability() ProbeCapability {
	if p.pingBin == "" {
		return ProbeCapability{
			Mode:      "ping",
			Source:    "icmp-ping",
			Supported: false,
			Reason:    "'ping' executable not found in PATH",
		}
	}
	return ProbeCapability{
		Mode:      "ping",
		Source:    "icmp-ping",
		Supported: true,
		Reason:    fmt.Sprintf("persistent streaming ping via %s", p.pingBin),
	}
}

func (p *PersistentPingProber) Probe(ctx context.Context, target string, timeout time.Duration) network.FloatMetric {
	const src = "icmp-ping"
	if p.pingBin == "" {
		return network.MissingFloat("ms", src, network.StatusUnsupported, "'ping' executable not found in PATH", time.Now())
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return network.MissingFloat("ms", src, network.StatusUnavailable, "empty target", time.Now())
	}

	w, err := p.getOrStartWorker(target)
	if err != nil {
		return network.MissingFloat("ms", src, network.StatusError, err.Error(), time.Now())
	}

	// Wait for either an unconsumed fresh sample or the next line emitted by the persistent ping worker.
	waitTimeout := timeout
	if waitTimeout <= 0 {
		waitTimeout = 800 * time.Millisecond
	}
	deadline := time.NewTimer(waitTimeout)
	defer deadline.Stop()

	for {
		w.mu.Lock()
		if w.seq > w.consumed && time.Since(w.latest.at) <= p.interval*2 {
			s := w.latest
			w.consumed = w.seq
			w.mu.Unlock()
			if s.timedOut {
				return network.MissingFloat("ms", src, network.StatusTimeout, s.errMsg, s.at)
			}
			return network.OKFloat(s.rttMs, "ms", src, s.at)
		}
		if w.exited {
			reason := w.exitErr
			w.mu.Unlock()
			p.removeWorker(target, w)
			if reason == "" {
				reason = "ping worker exited"
			}
			return network.MissingFloat("ms", src, network.StatusError, reason, time.Now())
		}
		ch := w.notifyCh
		w.mu.Unlock()

		select {
		case <-ch:
			continue
		case <-deadline.C:
			return network.MissingFloat("ms", src, network.StatusTimeout, "request timed out", time.Now())
		case <-ctx.Done():
			return network.MissingFloat("ms", src, network.StatusTimeout, "cancelled", time.Now())
		}
	}
}

func (p *PersistentPingProber) getOrStartWorker(target string) (*pingWorker, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errors.New("prober closed")
	}
	if w, ok := p.workers[target]; ok {
		w.mu.Lock()
		exited := w.exited
		w.mu.Unlock()
		if !exited {
			return w, nil
		}
		delete(p.workers, target)
	}

	bin := p.pingBin
	ip := net.ParseIP(target)
	isV6 := ip != nil && ip.To4() == nil
	if isV6 && runtime.GOOS == "darwin" && p.ping6Bin != "" {
		bin = p.ping6Bin
	}

	sec := p.interval.Seconds()
	if sec < 0.2 {
		sec = 0.2
	}
	intervalArg := fmt.Sprintf("%.2f", sec)

	var args []string
	if runtime.GOOS == "linux" {
		args = []string{"-n", "-O", "-i", intervalArg, target}
	} else {
		args = []string{"-n", "-i", intervalArg, target}
	}

	wCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(wCtx, bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}

	w := &pingWorker{
		target:   target,
		interval: p.interval,
		cancel:   cancel,
		done:     make(chan struct{}),
		notifyCh: make(chan struct{}),
	}
	p.workers[target] = w

	go func() {
		defer close(w.done)
		scanner := bufio.NewScanner(stdout)
		var lastErrLine string
		for scanner.Scan() {
			line := scanner.Text()
			rtt, isReply, isTimeout := ParsePingLine(line)
			if isReply {
				w.publish(pingSample{rttMs: rtt, at: time.Now()})
			} else if isTimeout {
				w.publish(pingSample{timedOut: true, errMsg: "request timed out", at: time.Now()})
			} else if strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "PING ") {
				lastErrLine = strings.TrimSpace(line)
			}
		}
		waitErr := cmd.Wait()
		w.mu.Lock()
		w.exited = true
		if lastErrLine != "" {
			w.exitErr = lastErrLine
		} else if waitErr != nil && wCtx.Err() == nil {
			w.exitErr = waitErr.Error()
		}
		close(w.notifyCh)
		w.mu.Unlock()
	}()

	return w, nil
}

func (w *pingWorker) publish(s pingSample) {
	w.mu.Lock()
	w.seq++
	s.seq = w.seq
	w.latest = s
	old := w.notifyCh
	w.notifyCh = make(chan struct{})
	close(old)
	w.mu.Unlock()
}

func (p *PersistentPingProber) removeWorker(target string, w *pingWorker) {
	p.mu.Lock()
	if cur, ok := p.workers[target]; ok && cur == w {
		delete(p.workers, target)
	}
	p.mu.Unlock()
}

func (p *PersistentPingProber) Close() error {
	p.mu.Lock()
	p.closed = true
	workers := make([]*pingWorker, 0, len(p.workers))
	for k, w := range p.workers {
		workers = append(workers, w)
		delete(p.workers, k)
	}
	p.mu.Unlock()

	for _, w := range workers {
		w.cancel()
		<-w.done
	}
	return nil
}

var (
	rePingTime = regexp.MustCompile(`time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms`)
)

// ParsePingLine parses a single line of Linux iputils or macOS BSD ping stdout.
func ParsePingLine(line string) (rttMs float64, isReply bool, isTimeout bool) {
	lower := strings.ToLower(strings.TrimSpace(line))
	if lower == "" {
		return 0, false, false
	}
	if m := rePingTime.FindStringSubmatch(lower); len(m) == 2 {
		v, err := strconv.ParseFloat(m[1], 64)
		if err == nil && !math.IsNaN(v) {
			return v, true, false
		}
	}
	if strings.Contains(lower, "no answer yet") ||
		strings.Contains(lower, "request timeout") ||
		strings.Contains(lower, "100% packet loss") ||
		strings.Contains(lower, "destination host unreachable") ||
		strings.Contains(lower, "network is unreachable") {
		return 0, false, true
	}
	return 0, false, false
}

// --- TCP Connect Prober (explicit opt-in / fallback) ---

type TCPProber struct {
	Port int
}

func NewTCPProber(port int) *TCPProber {
	if port <= 0 {
		port = 443
	}
	return &TCPProber{Port: port}
}

func (p *TCPProber) Capability() ProbeCapability {
	return ProbeCapability{
		Mode:      "tcp",
		Source:    "tcp-connect",
		Supported: true,
		Reason:    fmt.Sprintf("TCP connect handshake timing to port %d (not ICMP)", p.Port),
	}
}

func (p *TCPProber) Close() error { return nil }

func (p *TCPProber) Probe(ctx context.Context, target string, timeout time.Duration) network.FloatMetric {
	const src = "tcp-connect"
	host := target
	port := strconv.Itoa(p.Port)
	if h, prt, err := net.SplitHostPort(target); err == nil {
		host = h
		port = prt
	}
	dialer := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return network.MissingFloat("ms", src, network.StatusTimeout, err.Error(), time.Now())
		}
		return network.MissingFloat("ms", src, network.StatusError, err.Error(), time.Now())
	}
	rttMs := float64(time.Since(start).Microseconds()) / 1000.0
	_ = conn.Close()
	return network.OKFloat(rttMs, "ms", src, time.Now())
}

func resolveTargetIP(ctx context.Context, target string, timeout time.Duration) (net.IP, bool, error) {
	if ip := net.ParseIP(strings.TrimSpace(target)); ip != nil {
		return ip, ip.To4() == nil, nil
	}
	rCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(rCtx, "ip", target)
	if err != nil {
		return nil, false, err
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4, false, nil
		}
	}
	if len(ips) > 0 {
		return ips[0], ips[0].To4() == nil, nil
	}
	return nil, false, fmt.Errorf("no IP found for %s", target)
}

func isPermErr(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

func isNetworkDownErr(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETDOWN)
}
