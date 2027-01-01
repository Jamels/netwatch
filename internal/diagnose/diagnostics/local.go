package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"
)

func Clean(s string, limit int) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			r = ' '
		}
		if b.Len()+len(string(r)) > limit {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func inspect(ctx context.Context, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(cctx, name, args...).Output()
	return string(out), err
}

func configuredProxy(req *http.Request) (*url.URL, error) {
	// A native proxy without an exact supported route must not result in a direct retry.
	if runtime.GOOS == "darwin" {
		raw, err := inspect(req.Context(), "/usr/sbin/scutil", "--proxy")
		if err != nil {
			return nil, errors.New("system proxy configuration unavailable")
		}
		for _, line := range strings.Split(raw, "\n") {
			key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok {
				continue
			}
			switch strings.TrimSpace(key) {
			case "HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable":
				if strings.TrimSpace(value) == "1" {
					return nil, errors.New("native proxy routing is unsupported")
				}
			}
		}
	}
	keys := []string{"HTTP_PROXY", "http_proxy"}
	if req.URL.Scheme == "https" {
		keys = []string{"HTTPS_PROXY", "https_proxy"}
	}
	for _, key := range keys {
		value := os.Getenv(key)
		if value == "" {
			continue
		}
		if !strings.Contains(value, "://") {
			value = "http://" + value
		}
		u, err := url.Parse(value)
		if err != nil || u.Hostname() == "" {
			return nil, errors.New("configured proxy could not be parsed")
		}
		break
	}
	proxy, err := http.ProxyFromEnvironment(req)
	if err == nil && proxy == nil && (os.Getenv("ALL_PROXY") != "" || os.Getenv("all_proxy") != "") {
		return nil, errors.New("ALL_PROXY routing is unsupported")
	}
	return proxy, err
}

func local(ctx context.Context) []Probe {
	var probes []Probe
	add := func(stage, source, summary, detail string, status Status) {
		probes = append(probes, Probe{Stage: stage, Source: source, Observation: summary, Detail: Clean(detail, 4096), Status: status, Limitation: "Local configuration; not an observation of external reachability."})
	}
	list, err := net.Interfaces()
	var active, v4, v6 int
	var fields []string
	if err == nil {
		for _, nic := range list {
			if nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 {
				continue
			}
			active++
			addrs, _ := nic.Addrs()
			for _, a := range addrs {
				ip, _, _ := net.ParseCIDR(a.String())
				if ip.To4() != nil {
					v4++
				} else if ip != nil {
					v6++
				}
				fields = append(fields, nic.Name+" "+a.String())
			}
		}
		add("Interfaces", "OS interface table", fmt.Sprintf("%d active %s (%d IPv4, %d IPv6)", active, plural(active, "interface", "interfaces"), v4, v6), strings.Join(fields, "; "), Pass)
	} else {
		add("Interfaces", "OS interface table", "Could not inspect local interfaces", "", Unavailable)
	}
	var route, dns string
	var routeErr, dnsErr error
	switch runtime.GOOS {
	case "darwin":
		route, routeErr = inspect(ctx, "/sbin/route", "-n", "get", "default")
		dns, dnsErr = inspect(ctx, "/usr/sbin/scutil", "--dns")
	case "linux":
		route, routeErr = inspect(ctx, "ip", "route", "show", "default")
		b, e := os.ReadFile("/etc/resolv.conf")
		dns, dnsErr = string(b), e
	default:
		routeErr, dnsErr = errors.ErrUnsupported, errors.ErrUnsupported
	}
	if routeErr != nil {
		add("Default route", "OS route inspection", "Default route inspection unavailable", "", Unavailable)
	} else if strings.TrimSpace(route) == "" {
		add("Default route", "OS route inspection", "No IPv4 default route found", "", Inconclusive)
	} else {
		add("Default route", "OS route inspection", "IPv4 default route configured", route, Pass)
	}
	if dnsErr != nil {
		add("Resolvers", "OS resolver configuration", "Resolver configuration unavailable", "", Unavailable)
	} else {
		add("Resolvers", "OS resolver configuration", "System resolver configuration found", dns, Pass)
	}
	configured := false
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		configured = configured || os.Getenv(key) != ""
	}
	proxySummary := "No HTTP(S) environment proxy configured"
	if configured {
		proxySummary = "HTTP(S) environment proxy configured"
	}
	add("Proxy", "Process environment", proxySummary, "", Pass)
	return probes
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
