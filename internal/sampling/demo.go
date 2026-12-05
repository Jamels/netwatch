package sampling

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/platform"
	"github.com/Jamels/netwatch/internal/probes"
)

// DemoScenario provides a 100% deterministic, explicitly synthetic multi-room survey walkthrough.
// All metrics are stamped with Source="synthetic-demo" and IsDemo=true.
type DemoScenario struct {
	mu       sync.Mutex
	step     int64
	stepMult int64
}

func NewDemoScenario(interval time.Duration) *DemoScenario {
	mult := int64(1)
	if interval > 0 && interval <= 300*time.Millisecond {
		// Compress 100s walkthrough smoothly when fast interval is requested for short demo runs/tests.
		mult = 4
	}
	return &DemoScenario{stepMult: mult}
}

func (d *DemoScenario) OS() string   { return "synthetic-demo" }
func (d *DemoScenario) Arch() string { return "virtual" }

func (d *DemoScenario) ListInterfaces(_ context.Context) ([]platform.InterfaceInfo, error) {
	return []platform.InterfaceInfo{
		{
			Name:         "wlan0",
			Index:        1,
			Type:         platform.TypeWiFi,
			MAC:          "02:de:mo:00:00:01",
			Addresses:    []string{"192.0.2.10/24"},
			MTU:          1500,
			Up:           true,
			OperState:    "up",
			Wireless:     true,
			DefaultRoute: true,
			Source:       "synthetic-demo",
		},
	}, nil
}

type demoFrame struct {
	Location  string
	SSID      string
	BSSID     string
	RSSI      int
	Noise     int
	Channel   int
	Freq      int
	Band      string
	Width     int
	TxRate    float64
	RxRate    float64
	GWRTT     float64
	ExtRTT    float64
	DNSRTT    float64
	ExtLost   bool
	GWLost    bool
	DNSFailed bool
	Offline   bool
}

func (d *DemoScenario) frameAt(tick int64) demoFrame {
	sec := (tick * d.stepMult) % 100
	wave := math.Sin(float64(sec) * 0.45)

	switch {
	case sec < 20:
		// 00:00-00:19 Office: strong healthy baseline
		return demoFrame{
			Location: "Office",
			SSID:     "DemoBuilding-WiFi",
			BSSID:    "02:de:mo:ap:01:01",
			RSSI:     -46 + int(math.Round(wave*2)),
			Noise:    -92,
			Channel:  44,
			Freq:     5220,
			Band:     "5 GHz",
			Width:    80,
			TxRate:   866.7,
			RxRate:   866.7,
			GWRTT:    2.1 + 0.3*wave,
			ExtRTT:   12.4 + 1.2*wave,
			DNSRTT:   14.2 + 1.5*wave,
		}
	case sec < 35:
		// 00:20-00:34 Hallway: signal attenuation & AP roam at sec 26
		rssi := -54 - int(sec-20)*2
		bssid := "02:de:mo:ap:01:01"
		ch, freq, tx := 44, 5220, 650.0
		if sec >= 26 {
			bssid = "02:de:mo:ap:02:02"
			ch, freq, tx = 149, 5745, 520.0
			rssi = -68 - int((sec-26)/2)
		}
		return demoFrame{
			Location: "Hallway",
			SSID:     "DemoBuilding-WiFi",
			BSSID:    bssid,
			RSSI:     rssi,
			Noise:    -91,
			Channel:  ch,
			Freq:     freq,
			Band:     "5 GHz",
			Width:    80,
			TxRate:   tx,
			RxRate:   tx,
			GWRTT:    4.5 + 0.8*math.Abs(wave),
			ExtRTT:   16.8 + 2.0*math.Abs(wave),
			DNSRTT:   18.0,
		}
	case sec < 55:
		// 00:35-00:54 Kitchen: moderate signal, brief upstream latency spike (GW remains low)
		extRTT := 22.0 + 3.0*wave
		if sec >= 42 && sec <= 49 {
			extRTT = 132.0 + 18.0*math.Abs(wave)
		}
		return demoFrame{
			Location: "Kitchen",
			SSID:     "DemoBuilding-WiFi",
			BSSID:    "02:de:mo:ap:02:02",
			RSSI:     -61 + int(math.Round(wave*2)),
			Noise:    -90,
			Channel:  149,
			Freq:     5745,
			Band:     "5 GHz",
			Width:    80,
			TxRate:   585.0,
			RxRate:   540.0,
			GWRTT:    3.4 + 0.4*wave,
			ExtRTT:   extRTT,
			DNSRTT:   19.5,
		}
	case sec < 80:
		// 00:55-01:19 Garage: weak signal, packet loss, and a 5-second connectivity outage (67..71)
		if sec >= 67 && sec <= 71 {
			return demoFrame{
				Location:  "Garage",
				SSID:      "DemoBuilding-WiFi",
				BSSID:     "02:de:mo:ap:02:02",
				RSSI:      -86,
				Noise:     -89,
				Channel:   149,
				Freq:      5745,
				Band:      "5 GHz",
				Width:     40,
				GWLost:    true,
				ExtLost:   true,
				DNSFailed: true,
				Offline:   true,
			}
		}
		extLost := (sec%4 == 0)
		return demoFrame{
			Location:  "Garage",
			SSID:      "DemoBuilding-WiFi",
			BSSID:     "02:de:mo:ap:02:02",
			RSSI:      -79 - int(sec%4),
			Noise:     -89,
			Channel:   149,
			Freq:      5745,
			Band:      "5 GHz",
			Width:     40,
			TxRate:    144.4,
			RxRate:    130.0,
			GWRTT:     48.0 + 22.0*math.Abs(wave),
			ExtRTT:    88.0 + 30.0*math.Abs(wave),
			DNSRTT:    74.0,
			ExtLost:   extLost,
			DNSFailed: sec >= 62 && sec <= 66,
		}
	default:
		// 01:20-01:39 Return to Office (repeated visit): clean recovery on AP-01
		return demoFrame{
			Location: "Office",
			SSID:     "DemoBuilding-WiFi",
			BSSID:    "02:de:mo:ap:01:01",
			RSSI:     -45 + int(math.Round(wave*1.5)),
			Noise:    -92,
			Channel:  44,
			Freq:     5220,
			Band:     "5 GHz",
			Width:    80,
			TxRate:   866.7,
			RxRate:   866.7,
			GWRTT:    2.0 + 0.2*wave,
			ExtRTT:   12.0 + 1.0*wave,
			DNSRTT:   13.8,
		}
	}
}

func (d *DemoScenario) currentFrame() (demoFrame, int64) {
	d.mu.Lock()
	tick := d.step
	d.mu.Unlock()
	return d.frameAt(tick), tick
}

// AdvanceTick increments the deterministic synthetic frame counter.
func (d *DemoScenario) AdvanceTick() string {
	d.mu.Lock()
	d.step++
	f := d.frameAt(d.step)
	d.mu.Unlock()
	return f.Location
}

// CurrentLocation returns the synthetic room label for the current frame.
func (d *DemoScenario) CurrentLocation() string {
	f, _ := d.currentFrame()
	return f.Location
}

func (d *DemoScenario) DefaultRoute(_ context.Context) (platform.RouteInfo, error) {
	return platform.RouteInfo{
		Interface:        "wlan0",
		InterfaceType:    platform.TypeWiFi,
		Gateway:          "192.0.2.1",
		GatewayMAC:       "02:de:mo:gw:00:01",
		GatewayMACSource: "synthetic-demo",
		Family:           "ipv4",
		Source:           "synthetic-demo",
		Available:        true,
	}, nil
}

func (d *DemoScenario) WirelessInfo(_ context.Context, _ string) (network.WirelessMetrics, error) {
	f, _ := d.currentFrame()
	ts := time.Now()
	const src = "synthetic-demo"
	if f.Offline {
		return network.WirelessMetrics{
			Interface:         network.OKString("wlan0", src, ts),
			PowerOn:           true,
			Associated:        false,
			SSID:              network.MissingString(src, network.StatusUnavailable, "synthetic outage", ts),
			BSSID:             network.MissingString(src, network.StatusUnavailable, "synthetic outage", ts),
			BSSIDVendor:       network.MissingString(src, network.StatusUnavailable, "synthetic outage", ts),
			APAlias:           network.MissingString("manual", network.StatusUnavailable, "no manual AP alias", ts),
			Security:          network.MissingString(src, network.StatusUnavailable, "synthetic outage", ts),
			RSSI:              network.MissingInt("dBm", src, network.StatusUnavailable, "synthetic outage", ts),
			NoiseFloor:        network.MissingInt("dBm", src, network.StatusUnavailable, "synthetic outage", ts),
			SNR:               network.MissingInt("dB", src, network.StatusUnavailable, "synthetic outage", ts),
			FrequencyMHz:      network.MissingInt("MHz", src, network.StatusUnavailable, "synthetic outage", ts),
			Band:              network.MissingString(src, network.StatusUnavailable, "synthetic outage", ts),
			Channel:           network.MissingInt("", src, network.StatusUnavailable, "synthetic outage", ts),
			ChannelWidthMHz:   network.MissingInt("MHz", src, network.StatusUnavailable, "synthetic outage", ts),
			TxRateMbps:        network.MissingFloat("Mbps", src, network.StatusUnavailable, "synthetic outage", ts),
			RxRateMbps:        network.MissingFloat("Mbps", src, network.StatusUnavailable, "synthetic outage", ts),
			Standard:          network.OKString("802.11ax (Wi-Fi 6)", src, ts),
			NearbyAPCount:     network.OKInt(2, "aps", src, ts),
			ChannelCongestion: network.OKString("1 co-channel / 2 nearby (demo)", src, ts),
		}, nil
	}
	return network.WirelessMetrics{
		Interface:         network.OKString("wlan0", src, ts),
		PowerOn:           true,
		Associated:        true,
		SSID:              network.OKString(f.SSID, src, ts),
		BSSID:             network.OKString(f.BSSID, src, ts),
		BSSIDVendor:       network.OKString("DemoMesh Labs", src, ts),
		APAlias:           network.MissingString("manual", network.StatusUnavailable, "no manual AP alias", ts),
		Security:          network.OKString("WPA3 Personal", src, ts),
		RSSI:              network.OKInt(f.RSSI, "dBm", src, ts),
		NoiseFloor:        network.OKInt(f.Noise, "dBm", src, ts),
		SNR:               network.OKInt(f.RSSI-f.Noise, "dB", src, ts),
		FrequencyMHz:      network.OKInt(f.Freq, "MHz", src, ts),
		Band:              network.OKString(f.Band, src, ts),
		Channel:           network.OKInt(f.Channel, "", src, ts),
		ChannelWidthMHz:   network.OKInt(f.Width, "MHz", src, ts),
		TxRateMbps:        network.OKFloat(f.TxRate, "Mbps", src, ts),
		RxRateMbps:        network.OKFloat(f.RxRate, "Mbps", src, ts),
		Standard:          network.OKString("802.11ax (Wi-Fi 6)", src, ts),
		NearbyAPCount:     network.OKInt(2, "aps", src, ts),
		ChannelCongestion: network.OKString("1 co-channel / 2 nearby (demo)", src, ts),
	}, nil
}

func (d *DemoScenario) ScanNearby(_ context.Context, _ string) ([]network.NearbyAP, network.MetricStatus, string, error) {
	return []network.NearbyAP{
		{SSID: "DemoBuilding-WiFi", BSSID: "02:de:mo:ap:01:01", RSSI: -48, Channel: 44, FrequencyMHz: 5220, Band: "5 GHz", ChannelWidthMHz: 80, Standard: "802.11ax (Wi-Fi 6)"},
		{SSID: "DemoBuilding-WiFi", BSSID: "02:de:mo:ap:02:02", RSSI: -64, Channel: 149, FrequencyMHz: 5745, Band: "5 GHz", ChannelWidthMHz: 80, Standard: "802.11ax (Wi-Fi 6)"},
	}, network.StatusOK, "", nil
}

func (d *DemoScenario) Capabilities(_ context.Context, _ string) network.CapabilityReport {
	return network.CapabilityReport{
		OS:              "synthetic-demo",
		Arch:            "virtual",
		WirelessBackend: "synthetic-demo",
		RouteBackend:    "synthetic-demo",
		ICMPBackend:     "synthetic-demo",
		Items: []network.CapabilityItem{
			{Name: "Synthetic Demo Telemetry", Category: "demo", Status: network.StatusOK, Source: "synthetic-demo", Description: "Deterministic multi-room simulation (never substituted for live probes)"},
		},
	}
}

// DemoLatencyProber implements probes.LatencyProber for synthetic demo sessions.
type DemoLatencyProber struct {
	Scenario *DemoScenario
}

func (p *DemoLatencyProber) Capability() probes.ProbeCapability {
	return probes.ProbeCapability{
		Mode:      "demo",
		Source:    "synthetic-demo",
		Supported: true,
		Reason:    "deterministic synthetic probe generator",
	}
}

func (p *DemoLatencyProber) Close() error { return nil }

func (p *DemoLatencyProber) Probe(_ context.Context, target string, _ time.Duration) network.FloatMetric {
	f, _ := p.Scenario.currentFrame()
	ts := time.Now()
	const src = "synthetic-demo"
	if target == "192.0.2.1" {
		if f.GWLost || f.Offline {
			return network.MissingFloat("ms", src, network.StatusTimeout, "synthetic gateway timeout", ts)
		}
		return network.OKFloat(f.GWRTT, "ms", src, ts)
	}
	if f.ExtLost || f.Offline {
		return network.MissingFloat("ms", src, network.StatusTimeout, "synthetic external timeout", ts)
	}
	return network.OKFloat(f.ExtRTT, "ms", src, ts)
}

// DemoDNSProbe provides deterministic synthetic DNS probe values.
func (d *DemoScenario) ProbeDNS() network.FloatMetric {
	f, _ := d.currentFrame()
	ts := time.Now()
	const src = "synthetic-demo"
	if f.DNSFailed || f.Offline {
		return network.MissingFloat("ms", src, network.StatusTimeout, "synthetic DNS failure", ts)
	}
	return network.OKFloat(f.DNSRTT, "ms", src, ts)
}
