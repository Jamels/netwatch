package diagnostics

import (
	"context"
	"net/netip"
	"runtime"
	"strings"
)

type NetworkContext struct {
	Name      string `json:"name,omitempty"`
	Interface string `json:"interface,omitempty"`
	Gateway   string `json:"gateway,omitempty"`
}

func defaultRoute(os, output string) NetworkContext {
	var n NetworkContext
	switch os {
	case "linux":
		for line := range strings.SplitSeq(output, "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || f[0] != "default" {
				continue
			}
			for i := 1; i+1 < len(f); i++ {
				switch f[i] {
				case "dev":
					n.Interface = f[i+1]
				case "via":
					n.Gateway = f[i+1]
				}
			}
			break
		}
	case "darwin":
		for line := range strings.SplitSeq(output, "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), ":")
			switch key {
			case "interface":
				n.Interface = strings.TrimSpace(value)
			case "gateway":
				n.Gateway = strings.TrimSpace(value)
			}
		}
	}
	if _, err := netip.ParseAddr(n.Gateway); err != nil {
		n.Gateway = ""
	}
	n.Interface = Clean(n.Interface, 80)
	return n
}

func networkContext(ctx context.Context) NetworkContext {
	var n NetworkContext
	var output string
	switch runtime.GOOS {
	case "linux":
		output, _ = inspect(ctx, "ip", "route", "show", "default")
		n = defaultRoute("linux", output)
		if n.Interface == "" {
			output, _ = inspect(ctx, "ip", "-6", "route", "show", "default")
			n = defaultRoute("linux", output)
		}
		if n.Interface != "" {
			output, err := inspect(ctx, "nmcli", "-t", "--escape", "no", "-f", "ACTIVE,SSID", "dev", "wifi", "list", "ifname", n.Interface, "--rescan", "no")
			if err == nil {
				for line := range strings.SplitSeq(output, "\n") {
					if name, ok := strings.CutPrefix(line, "yes:"); ok {
						n.Name = name
						break
					}
				}
			}
			if n.Name == "" {
				output, err = inspect(ctx, "iwgetid", n.Interface, "-r")
				if err == nil {
					n.Name = strings.TrimRight(output, "\r\n")
				}
			}
		}
	case "darwin":
		output, _ = inspect(ctx, "/sbin/route", "-n", "get", "default")
		n = defaultRoute("darwin", output)
		if n.Interface == "" {
			output, _ = inspect(ctx, "/sbin/route", "-n", "get", "-inet6", "default")
			n = defaultRoute("darwin", output)
		}
		if n.Interface != "" {
			output, err := inspect(ctx, "/usr/sbin/networksetup", "-getairportnetwork", n.Interface)
			if err == nil {
				if name, ok := strings.CutPrefix(strings.TrimRight(output, "\r\n"), "Current Wi-Fi Network: "); ok {
					n.Name = name
				}
			}
			if n.Name == "" {
				output, err = inspect(ctx, "/usr/sbin/ipconfig", "getsummary", n.Interface)
				if err == nil {
					for line := range strings.SplitSeq(output, "\n") {
						if name, ok := strings.CutPrefix(strings.TrimSpace(line), "SSID : "); ok {
							n.Name = name
							break
						}
					}
				}
			}
		}
	}
	n.Name = Clean(n.Name, 128)
	return n
}
