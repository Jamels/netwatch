//go:build darwin && !cgo

package darwin

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

const backendName = "system_profiler (CGO_ENABLED=0 fallback)"

var (
	spCacheMu   sync.Mutex
	spCacheAt   time.Time
	spCacheData []byte
)

func collectCoreWLAN(ctx context.Context, iface string) (network.WirelessMetrics, error) {
	ts := time.Now()
	data, err := readSPProfilerCached(ctx)
	if err != nil {
		return missingMacWireless(iface, "system_profiler", network.StatusError, err.Error(), ts), nil
	}
	wm, parseErr := ParseMacOSSPProfiler(data, iface, ts)
	if parseErr != nil {
		return wm, nil
	}
	if wm.Channel.Status.IsAvailable() && wm.Band.Status.IsAvailable() {
		if freq := ChannelToFreqMHz(wm.Channel.Value, wm.Band.Value); freq > 0 {
			wm.FrequencyMHz = network.OKInt(freq, "MHz", wm.Channel.Source, ts)
		}
	}
	return wm, nil
}

func readSPProfilerCached(ctx context.Context) ([]byte, error) {
	spCacheMu.Lock()
	defer spCacheMu.Unlock()
	if len(spCacheData) > 0 && time.Since(spCacheAt) < 3*time.Second {
		return spCacheData, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "system_profiler", "SPAirPortDataType", "-json").Output()
	if err != nil {
		return nil, err
	}
	spCacheData = out
	spCacheAt = time.Now()
	return out, nil
}

func scanNearbyCoreWLAN(_ context.Context, _ string) ([]network.NearbyAP, network.MetricStatus, string, error) {
	return nil, network.StatusUnsupported, "nearby AP scanning on macOS requires a native CoreWLAN CGo build", nil
}

func listCoreWLANInterfaceNames() map[string]bool {
	out := map[string]bool{}
	cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(cctx, "networksetup", "-listallhardwareports").Output()
	if err != nil {
		return out
	}
	lines := strings.Split(string(raw), "\n")
	isWifi := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Hardware Port:") {
			lower := strings.ToLower(line)
			isWifi = strings.Contains(lower, "wi-fi") || strings.Contains(lower, "airport")
		} else if isWifi && strings.HasPrefix(line, "Device:") {
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if dev != "" {
				out[dev] = true
			}
			isWifi = false
		}
	}
	return out
}
