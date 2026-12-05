package probes

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

// DNSProber measures bounded DNS resolution latency.
type DNSProber struct {
	Resolver *net.Resolver
}

func NewDNSProber() *DNSProber {
	return &DNSProber{Resolver: net.DefaultResolver}
}

func (d *DNSProber) Probe(ctx context.Context, host string, timeout time.Duration) network.FloatMetric {
	const src = "dns-lookup"
	ts := time.Now()
	host = strings.TrimSpace(host)
	if host == "" {
		return network.MissingFloat("ms", src, network.StatusUnavailable, "no DNS target configured", ts)
	}
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}
	rCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resolver := d.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	start := time.Now()
	addrs, err := resolver.LookupHost(rCtx, host)
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		if rCtx.Err() == context.DeadlineExceeded {
			return network.MissingFloat("ms", src, network.StatusTimeout, "DNS query timed out", time.Now())
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return network.MissingFloat("ms", src, network.StatusTimeout, err.Error(), time.Now())
		}
		return network.MissingFloat("ms", src, network.StatusError, err.Error(), time.Now())
	}
	if len(addrs) == 0 {
		return network.MissingFloat("ms", src, network.StatusError, "DNS returned zero addresses", time.Now())
	}
	return network.OKFloat(elapsedMs, "ms", src, time.Now())
}
