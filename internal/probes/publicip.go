package probes

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

// PublicIPProber queries a user-configured endpoint when public IP tracking is explicitly enabled.
type PublicIPProber struct {
	Client *http.Client
}

func NewPublicIPProber() *PublicIPProber {
	return &PublicIPProber{
		Client: &http.Client{
			Timeout: 2 * time.Second,
		},
	}
}

func (p *PublicIPProber) Probe(ctx context.Context, endpoint string, timeout time.Duration) network.StringMetric {
	const src = "public-ip-http"
	ts := time.Now()
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return network.MissingString(src, network.StatusUnavailable, "no public IP endpoint configured", ts)
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return network.MissingString(src, network.StatusError, err.Error(), ts)
	}
	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		if cctx.Err() == context.DeadlineExceeded {
			return network.MissingString(src, network.StatusTimeout, "public IP lookup timed out", time.Now())
		}
		return network.MissingString(src, network.StatusError, err.Error(), time.Now())
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return network.MissingString(src, network.StatusError, err.Error(), time.Now())
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return network.MissingString(src, network.StatusError, resp.Status, time.Now())
	}
	ipStr := strings.TrimSpace(string(body))
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return network.MissingString(src, network.StatusError, "endpoint returned non-IP payload", time.Now())
	}
	return network.OKString(ip.String(), src, time.Now())
}
