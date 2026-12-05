//go:build linux

package linux

import (
	"context"
	"net"
	"os"
	"os/exec"
	"time"

	"github.com/Jamels/netwatch/internal/platform"
)

func readDefaultRoute(ctx context.Context) (platform.RouteInfo, error) {
	if f, err := os.Open("/proc/net/route"); err == nil {
		defer f.Close()
		iface, gw, ok, err := ParseProcNetRoute(f)
		if err == nil && ok {
			ri := platform.RouteInfo{
				Interface: iface,
				Gateway:   gw,
				Family:    "ipv4",
				Source:    "/proc/net/route",
				Available: true,
			}
			enrichLinuxRoute(ctx, &ri)
			return ri, nil
		}
	}

	if f6, err := os.Open("/proc/net/ipv6_route"); err == nil {
		defer f6.Close()
		iface, gw, ok, err := ParseProcNetIPv6Route(f6)
		if err == nil && ok {
			ri := platform.RouteInfo{
				Interface: iface,
				Gateway:   gw,
				Family:    "ipv6",
				Source:    "/proc/net/ipv6_route",
				Available: true,
			}
			enrichLinuxRoute(ctx, &ri)
			return ri, nil
		}
	}

	return platform.RouteInfo{
		Source:    "/proc/net/route",
		Available: false,
		Reason:    "no active default route found",
	}, nil
}

func enrichLinuxRoute(ctx context.Context, ri *platform.RouteInfo) {
	if ri == nil || !ri.Available {
		return
	}
	if ri.Interface != "" {
		isWifi := hasWirelessSysfs(ri.Interface)
		var flags net.Flags
		if ifi, err := net.InterfaceByName(ri.Interface); err == nil {
			flags = ifi.Flags
		}
		ri.InterfaceType = platform.ClassifyInterface(ri.Interface, flags, isWifi)
		ri.IsVPN = ri.InterfaceType == platform.TypeVPN
	}
	if ri.Gateway == "" || ri.IsVPN {
		return
	}
	if f, err := os.Open("/proc/net/arp"); err == nil {
		defer f.Close()
		if mac, found, _ := ParseProcNetARP(f, ri.Gateway, ri.Interface); found {
			ri.GatewayMAC = mac
			ri.GatewayMACSource = "/proc/net/arp"
			return
		}
	}
	if ipBin, err := exec.LookPath("ip"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
		defer cancel()
		if out, err := exec.CommandContext(cctx, ipBin, "neigh", "show", ri.Gateway).Output(); err == nil {
			if mac, found := ParseIPNeigh(string(out), ri.Gateway); found {
				ri.GatewayMAC = mac
				ri.GatewayMACSource = "ip-neigh"
			}
		}
	}
}
