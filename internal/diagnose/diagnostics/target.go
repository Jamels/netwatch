package diagnostics

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

type Target struct {
	URL      *url.URL
	Expected int
}

func ParseTarget(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	invalid := errors.New("enter a valid HTTP(S) URL or hostname, without credentials, query or fragment")
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\\?#") || strings.ContainsFunc(raw, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) {
		return Target{}, invalid
	}
	if !strings.Contains(raw, "://") {
		if ip, err := netip.ParseAddr(raw); err == nil && ip.Is6() {
			raw = "[" + raw + "]"
		}
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return Target{}, invalid
	}
	host := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err != nil || ip.Zone() != "" {
		if len(strings.TrimSuffix(host, ".")) > 253 {
			return Target{}, invalid
		}
		for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
				strings.ContainsFunc(label, func(c rune) bool {
					return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-')
				}) {
				return Target{}, invalid
			}
		}
	}
	port := u.Port()
	if strings.HasSuffix(u.Host, ":") {
		return Target{}, invalid
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return Target{}, invalid
		}
		port = strconv.Itoa(n)
	} else if u.Scheme == "https" {
		port = "443"
	} else {
		port = "80"
	}
	u.Host = net.JoinHostPort(host, port)
	if u.Path == "" {
		u.Path = "/"
	}
	return Target{URL: u}, nil
}

func (t Target) Checks() string {
	if t.URL.Scheme == "http" {
		return "DNS, TCP, HTTP"
	}
	return "DNS, TCP, TLS trust, HTTP"
}
