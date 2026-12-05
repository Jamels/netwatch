//go:build !linux && !darwin

package detect

import (
	"context"
	"net"
	"runtime"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/platform"
)

type otherProvider struct{}

func newPlatformProvider() platform.Provider {
	return &otherProvider{}
}

func (p *otherProvider) OS() string   { return runtime.GOOS }
func (p *otherProvider) Arch() string { return runtime.GOARCH }

func (p *otherProvider) ListInterfaces(_ context.Context) ([]platform.InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]platform.InterfaceInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		var addrs []string
		if rawAddrs, err := iface.Addrs(); err == nil {
			for _, a := range rawAddrs {
				addrs = append(addrs, a.String())
			}
		}
		typ := platform.ClassifyInterface(iface.Name, iface.Flags, false)
		out = append(out, platform.InterfaceInfo{
			Name:      iface.Name,
			Index:     iface.Index,
			Type:      typ,
			MAC:       iface.HardwareAddr.String(),
			Addresses: addrs,
			MTU:       iface.MTU,
			Up:        iface.Flags&net.FlagUp != 0,
			OperState: "unknown",
			VPN:       typ == platform.TypeVPN,
			Source:    "net.Interfaces",
		})
	}
	return out, nil
}

func (p *otherProvider) DefaultRoute(_ context.Context) (platform.RouteInfo, error) {
	return platform.RouteInfo{
		Source:    "unsupported",
		Available: false,
		Reason:    "default route inspection is supported on Linux and macOS",
	}, nil
}

func (p *otherProvider) WirelessInfo(_ context.Context, iface string) (network.WirelessMetrics, error) {
	now := time.Now()
	reason := "wireless telemetry is supported on Linux and macOS"
	return network.WirelessMetrics{
		Interface:         network.OKString(iface, "unsupported", now),
		SSID:              network.MissingString("unsupported", network.StatusUnsupported, reason, now),
		BSSID:             network.MissingString("unsupported", network.StatusUnsupported, reason, now),
		RSSI:              network.MissingInt("dBm", "unsupported", network.StatusUnsupported, reason, now),
		NoiseFloor:        network.MissingInt("dBm", "unsupported", network.StatusUnsupported, reason, now),
		SNR:               network.MissingInt("dB", "unsupported", network.StatusUnsupported, reason, now),
		FrequencyMHz:      network.MissingInt("MHz", "unsupported", network.StatusUnsupported, reason, now),
		Band:              network.MissingString("unsupported", network.StatusUnsupported, reason, now),
		Channel:           network.MissingInt("", "unsupported", network.StatusUnsupported, reason, now),
		ChannelWidthMHz:   network.MissingInt("MHz", "unsupported", network.StatusUnsupported, reason, now),
		TxRateMbps:        network.MissingFloat("Mbps", "unsupported", network.StatusUnsupported, reason, now),
		RxRateMbps:        network.MissingFloat("Mbps", "unsupported", network.StatusUnsupported, reason, now),
		Standard:          network.MissingString("unsupported", network.StatusUnsupported, reason, now),
		NearbyAPCount:     network.MissingInt("aps", "unsupported", network.StatusUnsupported, reason, now),
		ChannelCongestion: network.MissingString("unsupported", network.StatusUnsupported, reason, now),
	}, nil
}

func (p *otherProvider) ScanNearby(_ context.Context, _ string) ([]network.NearbyAP, network.MetricStatus, string, error) {
	return nil, network.StatusUnsupported, "nearby AP scanning is supported on Linux and macOS", nil
}

func (p *otherProvider) Capabilities(_ context.Context, _ string) network.CapabilityReport {
	return network.CapabilityReport{
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		WirelessBackend: "unsupported",
		RouteBackend:    "unsupported",
	}
}
