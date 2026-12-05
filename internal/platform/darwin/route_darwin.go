//go:build darwin

package darwin

import (
	"context"
	"net"
	"os/exec"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/Jamels/netwatch/internal/oui"
	"github.com/Jamels/netwatch/internal/platform"
)

func readDefaultRoute(ctx context.Context) (platform.RouteInfo, error) {
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return platform.RouteInfo{
			Source:    "bsd-routing-socket",
			Available: false,
			Reason:    err.Error(),
		}, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return platform.RouteInfo{
			Source:    "bsd-routing-socket",
			Available: false,
			Reason:    err.Error(),
		}, err
	}

	var best *platform.RouteInfo
	var v6Fallback *platform.RouteInfo
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&unix.RTF_UP == 0 || len(rm.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		dst := rm.Addrs[unix.RTAX_DST]
		gw := rm.Addrs[unix.RTAX_GATEWAY]
		mask := rm.Addrs[unix.RTAX_NETMASK]

		if best == nil && isDefaultIPv4(dst, mask) {
			ifaceName := resolveInterfaceName(rm.Index)
			if ifaceName == "" {
				continue
			}
			gwStr := extractGatewayIP(gw)
			best = &platform.RouteInfo{
				Interface: ifaceName,
				Gateway:   gwStr,
				Family:    "ipv4",
				Source:    "bsd-routing-socket",
				Available: true,
			}
		}

		if v6Fallback == nil && isDefaultIPv6(dst, mask) {
			ifaceName := resolveInterfaceName(rm.Index)
			if ifaceName == "" {
				continue
			}
			gwStr := extractGatewayIP(gw)
			v6Fallback = &platform.RouteInfo{
				Interface: ifaceName,
				Gateway:   gwStr,
				Family:    "ipv6",
				Source:    "bsd-routing-socket",
				Available: true,
			}
		}
	}

	if best == nil {
		best = v6Fallback
	}
	if best == nil {
		return platform.RouteInfo{
			Source:    "bsd-routing-socket",
			Available: false,
			Reason:    "no active default route found",
		}, nil
	}

	enrichDarwinRoute(ctx, best, msgs)
	return *best, nil
}

func enrichDarwinRoute(ctx context.Context, ri *platform.RouteInfo, msgs []route.Message) {
	if ri == nil || !ri.Available {
		return
	}
	if ri.Interface != "" {
		wifiNames := listCoreWLANInterfaceNames()
		var flags net.Flags
		if ifi, err := net.InterfaceByName(ri.Interface); err == nil {
			flags = ifi.Flags
		}
		ri.InterfaceType = platform.ClassifyInterface(ri.Interface, flags, wifiNames[ri.Interface])
		ri.IsVPN = ri.InterfaceType == platform.TypeVPN
	}
	if ri.Gateway == "" || ri.IsVPN {
		return
	}
	if mac, ok := lookupDarwinGatewayMACFromRIB(msgs, ri.Gateway); ok {
		ri.GatewayMAC = mac
		ri.GatewayMACSource = "bsd-routing-socket"
		return
	}
	if arpBin, err := exec.LookPath("arp"); err == nil {
		cctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
		defer cancel()
		if out, err := exec.CommandContext(cctx, arpBin, "-n", ri.Gateway).Output(); err == nil {
			if mac, found := ParseMacOSARP(string(out), ri.Gateway); found {
				ri.GatewayMAC = mac
				ri.GatewayMACSource = "arp"
			}
		}
	}
}

func lookupDarwinGatewayMACFromRIB(msgs []route.Message, gwIP string) (string, bool) {
	wantIP := net.ParseIP(gwIP)
	if wantIP == nil {
		return "", false
	}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&unix.RTF_LLINFO == 0 || len(rm.Addrs) <= unix.RTAX_GATEWAY {
			continue
		}
		dstStr := extractGatewayIP(rm.Addrs[unix.RTAX_DST])
		dstIP := net.ParseIP(dstStr)
		if dstIP == nil || !dstIP.Equal(wantIP) {
			continue
		}
		la, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
		if !ok || len(la.Addr) != 6 {
			continue
		}
		var zero [6]byte
		if [6]byte(la.Addr) == zero {
			continue
		}
		if norm, _, ok := oui.NormalizeMAC(net.HardwareAddr(la.Addr).String()); ok {
			return norm, true
		}
	}
	return "", false
}

func isDefaultIPv4(dst, mask route.Addr) bool {
	d4, ok := dst.(*route.Inet4Addr)
	if !ok || d4.IP != [4]byte{0, 0, 0, 0} {
		return false
	}
	if mask == nil {
		return true
	}
	switch m := mask.(type) {
	case *route.Inet4Addr:
		return m.IP == [4]byte{0, 0, 0, 0}
	case *route.DefaultAddr:
		return len(m.Raw) == 0
	default:
		return false
	}
}

func isDefaultIPv6(dst, mask route.Addr) bool {
	d6, ok := dst.(*route.Inet6Addr)
	if !ok {
		return false
	}
	for _, b := range d6.IP {
		if b != 0 {
			return false
		}
	}
	if mask == nil {
		return true
	}
	switch m := mask.(type) {
	case *route.Inet6Addr:
		for _, b := range m.IP {
			if b != 0 {
				return false
			}
		}
		return true
	case *route.DefaultAddr:
		return len(m.Raw) == 0
	default:
		return false
	}
}

func extractGatewayIP(addr route.Addr) string {
	switch a := addr.(type) {
	case *route.Inet4Addr:
		return net.IP(a.IP[:]).String()
	case *route.Inet6Addr:
		return net.IP(a.IP[:]).String()
	default:
		return ""
	}
}

func resolveInterfaceName(index int) string {
	if index <= 0 {
		return ""
	}
	ifi, err := net.InterfaceByIndex(index)
	if err != nil {
		return ""
	}
	return ifi.Name
}
