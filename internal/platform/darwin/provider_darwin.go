//go:build darwin

package darwin

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/platform"
)

// Provider implements platform.Provider for macOS.
type Provider struct{}

func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) OS() string   { return runtime.GOOS }
func (p *Provider) Arch() string { return runtime.GOARCH }

func (p *Provider) ListInterfaces(ctx context.Context) ([]platform.InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	route, _ := readDefaultRoute(ctx)
	wifiNames := listCoreWLANInterfaceNames()

	out := make([]platform.InterfaceInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		var addrs []string
		if rawAddrs, err := iface.Addrs(); err == nil {
			for _, a := range rawAddrs {
				addrs = append(addrs, a.String())
			}
		}
		typ := platform.ClassifyInterface(iface.Name, iface.Flags, wifiNames[iface.Name])
		oper := "down"
		if iface.Flags&net.FlagUp != 0 {
			oper = "up"
		}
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
			Source:       "net.Interfaces+CoreWLAN",
		})
	}
	return out, nil
}

func (p *Provider) DefaultRoute(ctx context.Context) (platform.RouteInfo, error) {
	return readDefaultRoute(ctx)
}

func (p *Provider) WirelessInfo(ctx context.Context, iface string) (network.WirelessMetrics, error) {
	if iface != "" {
		if ifaces, err := p.ListInterfaces(ctx); err == nil {
			for _, info := range ifaces {
				if info.Name == iface && !info.Wireless {
					return missingMacWireless(iface, "interface-type", network.StatusUnsupported,
						fmt.Sprintf("interface %s is %s (no 802.11 radio)", iface, info.Type), time.Now()), nil
				}
			}
		}
	}
	return collectCoreWLAN(ctx, iface)
}

func (p *Provider) ScanNearby(ctx context.Context, iface string) ([]network.NearbyAP, network.MetricStatus, string, error) {
	return scanNearbyCoreWLAN(ctx, iface)
}

func (p *Provider) Capabilities(ctx context.Context, iface string) network.CapabilityReport {
	hostname, _ := os.Hostname()
	report := network.CapabilityReport{
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		Hostname:        hostname,
		WirelessBackend: backendName,
		RouteBackend:    "bsd-routing-socket",
	}

	route, _ := p.DefaultRoute(ctx)
	routeStatus := network.StatusOK
	routeDesc := "No active default route"
	if route.Available {
		routeDesc = fmt.Sprintf("Default route via interface %s", route.Interface)
	} else {
		routeStatus = network.StatusUnavailable
	}
	report.Items = append(report.Items, network.CapabilityItem{
		Name:        "Default Route Discovery",
		Category:    "routing",
		Status:      routeStatus,
		Source:      route.Source,
		Description: routeDesc,
	})

	gwMACStatus := network.StatusUnavailable
	gwMACDesc := "Gateway neighbor MAC unavailable"
	gwMACSrc := "bsd-routing-socket"
	if route.GatewayMACSource != "" {
		gwMACSrc = route.GatewayMACSource
	}
	if route.IsVPN {
		gwMACStatus = network.StatusUnsupported
		gwMACDesc = fmt.Sprintf("Active default route is VPN interface %s (L3 tunnel has no ARP gateway MAC)", route.Interface)
	} else if route.GatewayMAC != "" {
		gwMACStatus = network.StatusOK
		gwMACDesc = "Gateway link-layer MAC resolved from BSD routing table / ARP"
	} else if route.Available && route.Gateway != "" {
		gwMACDesc = "Default gateway currently absent from BSD ARP / neighbor cache"
	}
	report.Items = append(report.Items, network.CapabilityItem{
		Name:        "Gateway MAC & Neighbor Lookup",
		Category:    "routing",
		Status:      gwMACStatus,
		Source:      gwMACSrc,
		Description: gwMACDesc,
	})

	wm, _ := p.WirelessInfo(ctx, iface)
	wifiStatus := network.StatusOK
	wifiDesc := "CoreWLAN connected radio metrics available (RSSI, Noise, Channel, TX Rate, Security)"
	if !wm.Associated && !wm.RSSI.Status.IsAvailable() {
		wifiStatus = wm.RSSI.Status
		wifiDesc = wm.RSSI.Reason
	}
	report.Items = append(report.Items, network.CapabilityItem{
		Name:        "Wireless Signal & Radio Telemetry",
		Category:    "wireless",
		Status:      wifiStatus,
		Source:      backendName,
		Description: wifiDesc,
	})

	idStatus := network.StatusOK
	idDesc := "SSID and BSSID available"
	idRem := ""
	if wm.Associated && (!wm.SSID.Status.IsAvailable() || !wm.BSSID.Status.IsAvailable()) {
		idStatus = wm.BSSID.Status
		if idStatus == "" {
			idStatus = network.StatusPermissionDenied
		}
		idDesc = "macOS withheld SSID/BSSID due to Location Services policy"
		idRem = locationDeniedHint
	}
	report.Items = append(report.Items, network.CapabilityItem{
		Name:        "SSID / BSSID Identity",
		Category:    "wireless",
		Status:      idStatus,
		Source:      backendName,
		Description: idDesc,
		Remediation: idRem,
	})

	return report
}
