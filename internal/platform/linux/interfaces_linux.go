//go:build linux

package linux

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/Jamels/netwatch/internal/platform"
)

func listLinuxInterfaces(ctx context.Context, wifiNames map[string]bool) ([]platform.InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	route, _ := readDefaultRoute(ctx)

	out := make([]platform.InterfaceInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		var addrs []string
		if rawAddrs, err := iface.Addrs(); err == nil {
			for _, a := range rawAddrs {
				addrs = append(addrs, a.String())
			}
		}
		isWifi := wifiNames[iface.Name] || hasWirelessSysfs(iface.Name)
		typ := platform.ClassifyInterface(iface.Name, iface.Flags, isWifi)
		oper := readOperState(iface.Name, iface.Flags)
		out = append(out, platform.InterfaceInfo{
			Name:         iface.Name,
			Index:        iface.Index,
			Type:         typ,
			MAC:          iface.HardwareAddr.String(),
			Addresses:    addrs,
			MTU:          iface.MTU,
			Up:           iface.Flags&net.FlagUp != 0,
			OperState:    oper,
			Wireless:     typ == platform.TypeWiFi,
			VPN:          typ == platform.TypeVPN,
			DefaultRoute: route.Available && route.Interface == iface.Name,
			Source:       "sysfs+net.Interfaces",
		})
	}
	return out, nil
}

func hasWirelessSysfs(name string) bool {
	if _, err := os.Stat(filepath.Join("/sys/class/net", name, "wireless")); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", name, "phy80211")); err == nil {
		return true
	}
	return false
}

func readOperState(name string, flags net.Flags) string {
	data, err := os.ReadFile(filepath.Join("/sys/class/net", name, "operstate"))
	if err == nil {
		s := strings.TrimSpace(string(data))
		if s != "" {
			return s
		}
	}
	if flags&net.FlagUp != 0 {
		return "up"
	}
	return "down"
}
