package platform

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/oui"
)

// InterfaceType categorizes a network interface cleanly across OSes.
type InterfaceType string

const (
	TypeWiFi     InterfaceType = "wifi"
	TypeEthernet InterfaceType = "ethernet"
	TypeVPN      InterfaceType = "vpn"
	TypeLoopback InterfaceType = "loopback"
	TypeVirtual  InterfaceType = "virtual"
	TypeOther    InterfaceType = "other"
)

// InterfaceInfo describes a discovered network interface.
type InterfaceInfo struct {
	Name         string        `json:"name"`
	Index        int           `json:"index"`
	Type         InterfaceType `json:"type"`
	MAC          string        `json:"mac,omitempty"`
	Addresses    []string      `json:"addresses,omitempty"`
	MTU          int           `json:"mtu"`
	Up           bool          `json:"up"`
	OperState    string        `json:"oper_state"`
	Wireless     bool          `json:"wireless"`
	VPN          bool          `json:"vpn"`
	DefaultRoute bool          `json:"default_route"`
	Source       string        `json:"source"`
}

// RouteInfo describes the active system default route and next-hop gateway link metadata.
type RouteInfo struct {
	Interface        string        `json:"interface"`
	InterfaceType    InterfaceType `json:"interface_type,omitempty"`
	Gateway          string        `json:"gateway"`
	GatewayMAC       string        `json:"gateway_mac,omitempty"`
	GatewayMACSource string        `json:"gateway_mac_source,omitempty"`
	Family           string        `json:"family"`
	Source           string        `json:"source"`
	Available        bool          `json:"available"`
	IsVPN            bool          `json:"is_vpn,omitempty"`
	Reason           string        `json:"reason,omitempty"`
}

// Provider abstracts OS-specific interface, routing, and wireless telemetry.
type Provider interface {
	OS() string
	Arch() string
	ListInterfaces(ctx context.Context) ([]InterfaceInfo, error)
	DefaultRoute(ctx context.Context) (RouteInfo, error)
	WirelessInfo(ctx context.Context, iface string) (network.WirelessMetrics, error)
	ScanNearby(ctx context.Context, iface string) ([]network.NearbyAP, network.MetricStatus, string, error)
	Capabilities(ctx context.Context, iface string) network.CapabilityReport
}

// ClassifyTopology produces a clear, honest human summary distinguishing the active AP,
// default gateway, VPN tunnel, and wired connections without fabricating relationships.
func ClassifyTopology(activeIface string, ifaceType InterfaceType, wm network.WirelessMetrics, gwIP, gwMAC string) string {
	wifiIface := strings.TrimSpace(wm.Interface.Value)
	if ifaceType == TypeVPN {
		if wm.Associated && wifiIface != "" {
			return fmt.Sprintf("VPN tunnel (%s) over Wi-Fi (%s) - gateway is VPN, AP is local Wi-Fi", activeIface, wifiIface)
		}
		return fmt.Sprintf("VPN tunnel (%s) - gateway is VPN endpoint", activeIface)
	}
	if !wm.Associated {
		if ifaceType == TypeEthernet {
			return fmt.Sprintf("Wired Ethernet (%s) - no wireless AP", activeIface)
		}
		if activeIface != "" {
			return fmt.Sprintf("Non-wireless interface (%s, %s)", activeIface, ifaceType)
		}
		return "No active default interface"
	}

	bssid := ""
	if wm.BSSID.Status.IsAvailable() {
		bssid, _, _ = oui.NormalizeMAC(wm.BSSID.Value)
	}
	normGW, gwBytes, gwOK := oui.NormalizeMAC(gwMAC)

	if bssid == "" {
		if wm.BSSID.Status == network.StatusPermissionDenied {
			return "AP BSSID restricted by Location Services; gateway shown separately"
		}
		return "Wi-Fi AP associated; BSSID unavailable"
	}
	if !gwOK || normGW == "" {
		if gwIP != "" {
			return "Wi-Fi AP connected; gateway MAC unavailable"
		}
		return "Wi-Fi AP connected; no gateway route"
	}
	if bssid == normGW {
		return "AP & gateway share MAC (likely integrated Wi-Fi router)"
	}
	if oui.SameOUI(bssid, normGW) && (gwBytes[0]&0x02 == 0) {
		return "Distinct AP & gateway MACs (same OUI vendor - multi-BSSID router or mesh)"
	}
	return "Separate AP & gateway MACs (separate router/AP, mesh node, or virtual BSSID)"
}

// FreqToBand converts an IEEE 802.11 center frequency in MHz to a human band string.
func FreqToBand(freqMHz int) string {
	switch {
	case freqMHz >= 2400 && freqMHz <= 2500:
		return "2.4 GHz"
	case freqMHz >= 5150 && freqMHz <= 5925:
		return "5 GHz"
	case freqMHz >= 5925 && freqMHz <= 7125:
		return "6 GHz"
	default:
		return ""
	}
}

// FreqToChannel converts an IEEE 802.11 frequency in MHz to a channel number.
func FreqToChannel(freqMHz int) int {
	switch {
	case freqMHz == 2484:
		return 14
	case freqMHz >= 2412 && freqMHz <= 2472:
		return (freqMHz - 2407) / 5
	case freqMHz >= 5160 && freqMHz <= 5885:
		return (freqMHz - 5000) / 5
	case freqMHz >= 5955 && freqMHz <= 7115:
		return (freqMHz - 5950) / 5
	default:
		return 0
	}
}

// ClassifyInterface categorizes an interface name and OS flags into an InterfaceType.
func ClassifyInterface(name string, flags net.Flags, isWireless bool) InterfaceType {
	lower := strings.ToLower(name)
	if flags&net.FlagLoopback != 0 || lower == "lo" || lower == "lo0" {
		return TypeLoopback
	}
	if isWireless {
		return TypeWiFi
	}
	vpnPrefixes := []string{"tun", "tap", "utun", "wg", "tailscale", "ppp", "ipsec", "zt", "nordlynx", "proton", "mullvad", "gif", "stf"}
	for _, p := range vpnPrefixes {
		if strings.HasPrefix(lower, p) {
			return TypeVPN
		}
	}
	if flags&net.FlagPointToPoint != 0 {
		return TypeVPN
	}
	virtPrefixes := []string{"docker", "veth", "br-", "virbr", "vmnet", "vboxnet", "sit", "dummy", "awdl", "llw", "anpi", "bridge"}
	for _, p := range virtPrefixes {
		if strings.HasPrefix(lower, p) {
			return TypeVirtual
		}
	}
	ethPrefixes := []string{"eth", "enp", "eno", "ens", "enx", "em", "p2p"}
	for _, p := range ethPrefixes {
		if strings.HasPrefix(lower, p) {
			return TypeEthernet
		}
	}
	if strings.HasPrefix(lower, "en") {
		return TypeEthernet
	}
	if strings.HasPrefix(lower, "wl") {
		return TypeWiFi
	}
	return TypeOther
}

// SummarizeChannelCongestion computes an explicit nearby-AP summary from scan results.
func SummarizeChannelCongestion(aps []network.NearbyAP, activeChannel int, source string, ts time.Time) (network.IntMetric, network.StringMetric) {
	if len(aps) == 0 {
		return network.OKInt(0, "aps", source, ts), network.OKString("0 nearby APs", source, ts)
	}
	coChannel := 0
	for _, ap := range aps {
		if activeChannel > 0 && ap.Channel == activeChannel {
			coChannel++
		}
	}
	if activeChannel > 0 {
		return network.OKInt(len(aps), "aps", source, ts),
			network.OKString(fmt.Sprintf("%d co-channel ch %d / %d total", coChannel, activeChannel, len(aps)), source, ts)
	}
	return network.OKInt(len(aps), "aps", source, ts),
		network.OKString(fmt.Sprintf("%d nearby APs", len(aps)), source, ts)
}
