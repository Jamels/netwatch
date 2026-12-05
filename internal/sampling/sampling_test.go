package sampling

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/config"
	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/platform"
	"github.com/Jamels/netwatch/internal/platform/stub"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/probes"
)

type slowFakeProber struct {
	mu    sync.Mutex
	calls int
	delay time.Duration
}

func (p *slowFakeProber) Capability() probes.ProbeCapability {
	return probes.ProbeCapability{Mode: "fake", Source: "fake-icmp", Supported: true}
}
func (p *slowFakeProber) Close() error { return nil }
func (p *slowFakeProber) Probe(ctx context.Context, target string, timeout time.Duration) network.FloatMetric {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	if p.delay > 0 {
		select {
		case <-time.After(p.delay):
		case <-ctx.Done():
			return network.MissingFloat("ms", "fake-icmp", network.StatusTimeout, "cancelled", time.Now())
		}
	}
	if target == "192.168.1.1" {
		return network.OKFloat(2.5, "ms", "fake-icmp", time.Now())
	}
	return network.OKFloat(15.2, "ms", "fake-icmp", time.Now())
}

func TestRingBufferBoundedCapacity(t *testing.T) {
	rb := NewRingBuffer[int](3)
	for i := 1; i <= 5; i++ {
		rb.Push(i)
	}
	if rb.Len() != 3 {
		t.Fatalf("expected len 3, got %d", rb.Len())
	}
	got := rb.Snapshot()
	want := []int{3, 4, 5}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("snapshot=%v want %v", got, want)
		}
	}
	last2 := rb.LastN(2)
	if len(last2) != 2 || last2[0] != 4 || last2[1] != 5 {
		t.Fatalf("LastN(2)=%v", last2)
	}
}

func TestSamplingEngineRedactsMarksAndDetectsGaps(t *testing.T) {
	start := time.Unix(1700000000, 0)
	fc := NewFakeClock(start)

	sp := stub.New()
	sp.Route = platform.RouteInfo{Interface: "wlan0", Gateway: "192.168.1.1", Family: "ipv4", Source: "stub", Available: true}
	sp.Wireless = network.WirelessMetrics{
		Interface:  network.OKString("wlan0", "stub", start),
		PowerOn:    true,
		Associated: true,
		SSID:       network.OKString("PrivateOffice", "stub", start),
		BSSID:      network.OKString("11:22:33:44:55:66", "stub", start),
		RSSI:       network.OKInt(-50, "dBm", "stub", start),
	}

	cfg := config.Default()
	cfg.Probes.DisableDNSProbe = true
	cfg.Sampling.Interval = config.Duration{Duration: time.Second}

	var mu sync.Mutex
	var recorded []network.Sample

	eng := NewEngine(EngineOptions{
		SessionID:     "sess-test",
		Config:        cfg,
		Provider:      sp,
		Prober:        &slowFakeProber{},
		Pseudonymizer: privacy.NewPseudonymizer(false),
		Clock:         fc,
		Recording:     true,
		OnSample: func(s network.Sample) {
			mu.Lock()
			recorded = append(recorded, s)
			mu.Unlock()
		},
		OnMarkLocation: func(label string, at time.Time, elapsedMs int64) (int64, int, error) {
			return 7, 1, nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()

	// Wait for initial tick (seq 0)
	select {
	case s0 := <-eng.Samples():
		if s0.Wireless.SSID.Value != "NET-01" || s0.Wireless.BSSID.Value != "AP-01" || s0.Perf.GatewayIP.Value != "GW-01" {
			t.Fatalf("expected pseudonymized initial sample, got ssid=%q bssid=%q gw=%q",
				s0.Wireless.SSID.Value, s0.Wireless.BSSID.Value, s0.Perf.GatewayIP.Value)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for initial sample")
	}

	if _, err := eng.MarkLocation("Kitchen"); err != nil {
		t.Fatal(err)
	}

	// Simulate normal 1s tick -> marker must be attached
	fc.Advance(1 * time.Second)
	select {
	case s1 := <-eng.Samples():
		if s1.MarkerLabel != "Kitchen" || s1.MarkerID != 7 {
			t.Fatalf("expected Kitchen marker_id=7, got %q/%d", s1.MarkerLabel, s1.MarkerID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for second sample")
	}

	// Simulate system sleep jump of 5 seconds -> delayed + MissedBefore > 0 + recording_gap event
	fc.Advance(5 * time.Second)
	select {
	case s2 := <-eng.Samples():
		if !s2.Delayed || s2.MissedBefore < 3 {
			t.Fatalf("expected delayed sample with missed ticks, got delayed=%v missed=%d", s2.Delayed, s2.MissedBefore)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for post-sleep sample")
	}

	cancel()
	<-done

	mu.Lock()
	count := len(recorded)
	mu.Unlock()
	if count < 3 {
		t.Fatalf("expected >= 3 recorded samples, got %d", count)
	}
}

func TestDemoScenarioDeterministicWalkthrough(t *testing.T) {
	ds := NewDemoScenario(time.Second)
	locs := map[string]bool{}
	seenRoamBSSID := map[string]bool{}
	seenOffline := false

	for i := int64(0); i < 100; i++ {
		if i > 0 {
			ds.AdvanceTick()
		}
		locs[ds.CurrentLocation()] = true
		wm, err := ds.WirelessInfo(context.Background(), "wlan0")
		if err != nil {
			t.Fatal(err)
		}
		if wm.BSSID.Status.IsAvailable() {
			seenRoamBSSID[wm.BSSID.Value] = true
		}
		if !wm.Associated {
			seenOffline = true
		}
	}
	for _, want := range []string{"Office", "Hallway", "Kitchen", "Garage"} {
		if !locs[want] {
			t.Fatalf("expected demo walkthrough to visit %q, visited=%v", want, locs)
		}
	}
	if len(seenRoamBSSID) < 2 || !seenOffline {
		t.Fatalf("expected demo scenario to show AP roam (%v) and outage (%v)", seenRoamBSSID, seenOffline)
	}
}

func TestDualPrivacyLiveVsStoredOUIAndTopology(t *testing.T) {
	start := time.Unix(1700001000, 0)
	fc := NewFakeClock(start)

	sp := stub.New()
	sp.Route = platform.RouteInfo{
		Interface:        "wlan0",
		InterfaceType:    platform.TypeWiFi,
		Gateway:          "192.168.1.1",
		GatewayMAC:       "5a:c3:3c:28:67:08", // locally administered -> must stay Unknown, never guess vendor/model
		GatewayMACSource: "/proc/net/arp",
		Family:           "ipv4",
		Source:           "/proc/net/route",
		Available:        true,
	}
	sp.Wireless = network.WirelessMetrics{
		Interface:  network.OKString("wlan0", "nl80211", start),
		PowerOn:    true,
		Associated: true,
		SSID:       network.OKString("RealOfficeWiFi", "nl80211", start),
		BSSID:      network.OKString("00:15:6d:11:22:33", "nl80211", start), // Ubiquiti OUI
		Security:   network.OKString("WPA3 Personal", "nl80211", start),
		RSSI:       network.OKInt(-49, "dBm", "nl80211", start),
	}

	cfg := config.Default()
	cfg.Probes.DisableDNSProbe = true
	_ = cfg.SetAPAlias("00:15:6d:11:22:33", "Studio Ceiling AP")
	_ = cfg.SetRouterAlias("192.168.1.1", "Edge Router")

	var mu sync.Mutex
	var storedSamples []network.Sample

	eng := NewEngine(EngineOptions{
		SessionID:     "dual-privacy-test",
		Config:        cfg,
		Provider:      sp,
		Prober:        &slowFakeProber{},
		Pseudonymizer: privacy.NewPseudonymizer(false),
		Clock:         fc,
		Recording:     true,
		OnSample: func(s network.Sample) {
			mu.Lock()
			storedSamples = append(storedSamples, s)
			mu.Unlock()
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()

	select {
	case u := <-eng.LiveUpdates():
		// Live copy has real local identifiers, OUI vendor, aliases, and never fabricated LAA router vendor/model
		if u.Live.Wireless.SSID.Value != "RealOfficeWiFi" || u.Live.Wireless.BSSID.Value != "00:15:6d:11:22:33" {
			t.Fatalf("expected live sample to show real SSID/BSSID, got ssid=%q bssid=%q", u.Live.Wireless.SSID.Value, u.Live.Wireless.BSSID.Value)
		}
		if u.Live.Wireless.BSSIDVendor.Value != "Ubiquiti Inc" || u.Live.Wireless.BSSIDVendor.Source != "oui-db" {
			t.Fatalf("expected Ubiquiti Inc from oui-db, got %+v", u.Live.Wireless.BSSIDVendor)
		}
		if u.Live.Wireless.APAlias.Value != "Studio Ceiling AP" || u.Live.Perf.RouterAlias.Value != "Edge Router" {
			t.Fatalf("expected manual aliases on live sample, got ap=%+v router=%+v", u.Live.Wireless.APAlias, u.Live.Perf.RouterAlias)
		}
		if u.Live.Perf.GatewayIP.Value != "192.168.1.1" || u.Live.Perf.GatewayMAC.Value != "5a:c3:3c:28:67:08" {
			t.Fatalf("expected live gateway IP/MAC, got ip=%q mac=%q", u.Live.Perf.GatewayIP.Value, u.Live.Perf.GatewayMAC.Value)
		}
		if u.Live.Perf.RouterVendor.Status.IsAvailable() || u.Live.Perf.RouterModel.Status.IsAvailable() {
			t.Fatalf("expected LAA gateway MAC and disabled UPnP to leave RouterVendor/Model unavailable, got vendor=%+v model=%+v",
				u.Live.Perf.RouterVendor, u.Live.Perf.RouterModel)
		}

		// Stored copy MUST strictly redact SSID, BSSID, GatewayIP, GatewayMAC, and personal aliases
		if u.Stored.Wireless.SSID.Value != "NET-01" || u.Stored.Wireless.BSSID.Value != "AP-01" ||
			u.Stored.Perf.GatewayIP.Value != "GW-01" || u.Stored.Perf.GatewayMAC.Value != "MAC-01" {
			t.Fatalf("expected stored sample pseudonymized, got ssid=%q bssid=%q gw=%q gwmac=%q",
				u.Stored.Wireless.SSID.Value, u.Stored.Wireless.BSSID.Value, u.Stored.Perf.GatewayIP.Value, u.Stored.Perf.GatewayMAC.Value)
		}
		if u.Stored.Wireless.APAlias.Status.IsAvailable() || u.Stored.Perf.RouterAlias.Status.IsAvailable() {
			t.Fatalf("expected manual aliases redacted from stored sample")
		}
		if u.Stored.Wireless.Security.Value != "WPA3 Personal" {
			t.Fatalf("expected security protocol preserved in stored sample, got %+v", u.Stored.Wireless.Security)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for LiveUpdates sample")
	}

	// Test VPN-over-Wi-Fi transition
	sp.Route = platform.RouteInfo{
		Interface:     "utun4",
		InterfaceType: platform.TypeVPN,
		Gateway:       "10.8.0.1",
		IsVPN:         true,
		Family:        "ipv4",
		Source:        "bsd-routing-socket",
		Available:     true,
	}
	fc.Advance(1 * time.Second)
	select {
	case u2 := <-eng.LiveUpdates():
		if !u2.Live.Perf.IsVPN || u2.Live.InterfaceName != "utun4" {
			t.Fatalf("expected VPN route on utun4, got iface=%q isVPN=%v", u2.Live.InterfaceName, u2.Live.Perf.IsVPN)
		}
		if !u2.Live.Wireless.Associated || u2.Live.Wireless.BSSIDVendor.Value != "Ubiquiti Inc" {
			t.Fatalf("expected underlying Wi-Fi AP info preserved during VPN-over-Wi-Fi, got %+v", u2.Live.Wireless)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for VPN sample update")
	}

	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(storedSamples) < 2 {
		t.Fatalf("expected >= 2 stored samples, got %d", len(storedSamples))
	}
	for _, s := range storedSamples {
		if s.Wireless.SSID.Value == "RealOfficeWiFi" || s.Perf.GatewayIP.Value == "192.168.1.1" || s.Perf.GatewayMAC.Value == "5a:c3:3c:28:67:08" {
			t.Fatalf("raw identifier leaked into OnSample storage callback: %+v", s)
		}
	}
}
