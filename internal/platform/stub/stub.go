package stub

import (
	"context"
	"sync"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/platform"
)

// Provider is a thread-safe deterministic platform.Provider for unit and integration tests.
type Provider struct {
	mu         sync.RWMutex
	OSName     string
	ArchName   string
	Interfaces []platform.InterfaceInfo
	Route      platform.RouteInfo
	Wireless   network.WirelessMetrics
	WirelessFn func(iface string) (network.WirelessMetrics, error)
	RouteFn    func() (platform.RouteInfo, error)
	Nearby     []network.NearbyAP
	NearbyStat network.MetricStatus
	NearbyMsg  string
	Caps       network.CapabilityReport
}

func New() *Provider {
	return &Provider{
		OSName:     "linux",
		ArchName:   "amd64",
		NearbyStat: network.StatusOK,
	}
}

func (p *Provider) OS() string   { return p.OSName }
func (p *Provider) Arch() string { return p.ArchName }

func (p *Provider) ListInterfaces(_ context.Context) ([]platform.InterfaceInfo, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]platform.InterfaceInfo, len(p.Interfaces))
	copy(out, p.Interfaces)
	return out, nil
}

func (p *Provider) DefaultRoute(_ context.Context) (platform.RouteInfo, error) {
	p.mu.RLock()
	fn := p.RouteFn
	r := p.Route
	p.mu.RUnlock()
	if fn != nil {
		return fn()
	}
	return r, nil
}

func (p *Provider) WirelessInfo(_ context.Context, iface string) (network.WirelessMetrics, error) {
	p.mu.RLock()
	fn := p.WirelessFn
	w := p.Wireless
	p.mu.RUnlock()
	if fn != nil {
		return fn(iface)
	}
	return w, nil
}

func (p *Provider) ScanNearby(_ context.Context, _ string) ([]network.NearbyAP, network.MetricStatus, string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]network.NearbyAP, len(p.Nearby))
	copy(out, p.Nearby)
	return out, p.NearbyStat, p.NearbyMsg, nil
}

func (p *Provider) Capabilities(_ context.Context, _ string) network.CapabilityReport {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.Caps
}
