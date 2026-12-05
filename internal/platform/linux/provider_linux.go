//go:build linux

package linux

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/mdlayher/wifi"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/platform"
)

// Provider implements platform.Provider for Linux.
type Provider struct{}

func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) OS() string   { return runtime.GOOS }
func (p *Provider) Arch() string { return runtime.GOARCH }

func (p *Provider) ListInterfaces(ctx context.Context) ([]platform.InterfaceInfo, error) {
	return listLinuxInterfaces(ctx, nl80211WifiNames())
}

func (p *Provider) DefaultRoute(ctx context.Context) (platform.RouteInfo, error) {
	return readDefaultRoute(ctx)
}

func (p *Provider) WirelessInfo(ctx context.Context, iface string) (network.WirelessMetrics, error) {
	// If the caller explicitly selected or defaulted to a wired/VPN interface, avoid misreporting Wi-Fi.
	if iface != "" {
		if ifaces, err := p.ListInterfaces(ctx); err == nil {
			for _, info := range ifaces {
				if info.Name == iface && !info.Wireless {
					return missingWirelessMetrics(iface, "interface-type", network.StatusUnsupported,
						fmt.Sprintf("interface %s is %s (no 802.11 radio)", iface, info.Type), time.Now()), nil
				}
			}
		}
	}

	wm, hasRadio, err := collectNL80211(ctx, iface)
	if err == nil && hasRadio {
		// Enrich missing channel width or noise floor from iw only if needed.
		if iwBinaryPath() != "" && wm.Associated && (!wm.NoiseFloor.Status.IsAvailable() || !wm.ChannelWidthMHz.Status.IsAvailable()) {
			if iwWM, iwOK, _ := collectIW(ctx, wm.Interface.Value); iwOK {
				if !wm.NoiseFloor.Status.IsAvailable() && iwWM.NoiseFloor.Status.IsAvailable() {
					wm.NoiseFloor = iwWM.NoiseFloor
					if wm.RSSI.Status.IsAvailable() {
						wm.SNR = network.OKInt(wm.RSSI.Value-wm.NoiseFloor.Value, "dB", iwWM.NoiseFloor.Source, time.Now())
					}
				}
				if !wm.ChannelWidthMHz.Status.IsAvailable() && iwWM.ChannelWidthMHz.Status.IsAvailable() {
					wm.ChannelWidthMHz = iwWM.ChannelWidthMHz
				}
				if !wm.Standard.Status.IsAvailable() && iwWM.Standard.Status.IsAvailable() {
					wm.Standard = iwWM.Standard
				}
			}
		}
		if wm.Associated && !wm.Security.Status.IsAvailable() && wm.BSSID.Status.IsAvailable() {
			if sec, ok := scanSecurityIW(ctx, wm.Interface.Value, wm.BSSID.Value); ok {
				wm.Security = network.OKString(sec, "iw-scan-dump", time.Now())
			}
		}
		return wm, nil
	}

	// Fall back to iw if nl80211 could not open or returned an error.
	if iwBinaryPath() != "" {
		iwWM, iwOK, iwErr := collectIW(ctx, iface)
		if iwOK {
			if iwWM.Associated && !iwWM.Security.Status.IsAvailable() && iwWM.BSSID.Status.IsAvailable() {
				if sec, ok := scanSecurityIW(ctx, iwWM.Interface.Value, iwWM.BSSID.Value); ok {
					iwWM.Security = network.OKString(sec, "iw-scan-dump", time.Now())
				}
			}
			return iwWM, nil
		}
		if iwErr == nil {
			return iwWM, nil
		}
	}

	if err != nil {
		return missingWirelessMetrics(iface, "nl80211", network.StatusUnsupported, err.Error(), time.Now()), nil
	}
	return wm, nil
}

func (p *Provider) ScanNearby(ctx context.Context, iface string) ([]network.NearbyAP, network.MetricStatus, string, error) {
	aps, status, reason, err := scanNearbyNL80211(iface)
	if status == network.StatusOK {
		return aps, status, reason, err
	}
	if iwBinaryPath() != "" {
		return scanNearbyIW(ctx, iface)
	}
	return aps, status, reason, err
}

func (p *Provider) Capabilities(ctx context.Context, iface string) network.CapabilityReport {
	hostname, _ := os.Hostname()
	report := network.CapabilityReport{
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Hostname:     hostname,
		RouteBackend: "/proc/net/route",
	}

	nlOK := false
	wifiIfaces := []string{}
	if c, err := wifi.New(); err == nil {
		nlOK = true
		if list, err := c.Interfaces(); err == nil {
			for _, ifi := range list {
				if ifi.Name != "" {
					wifiIfaces = append(wifiIfaces, ifi.Name)
				}
			}
		}
		_ = c.Close()
	}

	iwPath := iwBinaryPath()
	switch {
	case nlOK && iwPath != "":
		report.WirelessBackend = "nl80211 + iw fallback"
	case nlOK:
		report.WirelessBackend = "nl80211"
	case iwPath != "":
		report.WirelessBackend = "iw fallback"
	default:
		report.WirelessBackend = "none (nl80211 unavailable and iw not installed)"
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
	gwMACSrc := "/proc/net/arp"
	if route.GatewayMACSource != "" {
		gwMACSrc = route.GatewayMACSource
	}
	if route.IsVPN {
		gwMACStatus = network.StatusUnsupported
		gwMACDesc = fmt.Sprintf("Active default route is VPN interface %s (L3 tunnel has no ARP gateway MAC)", route.Interface)
	} else if route.GatewayMAC != "" {
		gwMACStatus = network.StatusOK
		gwMACDesc = "Gateway link-layer MAC resolved from OS neighbor/ARP table"
	} else if route.Available && route.Gateway != "" {
		gwMACDesc = "Default gateway currently absent from /proc/net/arp / neighbor table"
	}
	report.Items = append(report.Items, network.CapabilityItem{
		Name:        "Gateway MAC & Neighbor Lookup",
		Category:    "routing",
		Status:      gwMACStatus,
		Source:      gwMACSrc,
		Description: gwMACDesc,
	})

	wifiStatus := network.StatusOK
	wifiDesc := fmt.Sprintf("Detected wireless interface(s): %d", len(wifiIfaces))
	wifiRem := ""
	if len(wifiIfaces) == 0 {
		wifiStatus = network.StatusUnsupported
		wifiDesc = "No nl80211 wireless interfaces present on this host (Ethernet/virtual mode)"
		wifiRem = "Connect a Wi-Fi adapter or run in Ethernet/tunnel monitoring mode."
	}
	report.Items = append(report.Items, network.CapabilityItem{
		Name:        "Wireless Telemetry (RSSI / SSID / BSSID / Security / Bitrate)",
		Category:    "wireless",
		Status:      wifiStatus,
		Source:      report.WirelessBackend,
		Description: wifiDesc,
		Remediation: wifiRem,
	})

	noiseStatus := network.StatusUnsupported
	noiseDesc := "Noise floor depends on Wi-Fi driver survey support"
	if len(wifiIfaces) > 0 {
		wm, err := p.WirelessInfo(ctx, iface)
		if err == nil && wm.NoiseFloor.Status.IsAvailable() {
			noiseStatus = network.StatusOK
			noiseDesc = "Driver reports channel survey noise floor (SNR computed)"
		} else {
			noiseDesc = "Connected driver may omit survey noise floor; reported as unsupported rather than fabricated"
		}
	}
	report.Items = append(report.Items, network.CapabilityItem{
		Name:        "Noise Floor & SNR",
		Category:    "wireless",
		Status:      noiseStatus,
		Source:      report.WirelessBackend,
		Description: noiseDesc,
	})

	if iwPath == "" {
		report.Warnings = append(report.Warnings, "Optional fallback tool 'iw' was not found in PATH; nl80211 remains primary.")
	}

	return report
}
