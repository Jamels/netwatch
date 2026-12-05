package events

import (
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/config"
	"github.com/Jamels/netwatch/internal/network"
)

func makeSample(seq int64, rssi int, gw, ext float64, conn network.ConnectivityStatus) network.Sample {
	ts := time.Unix(1700000000+seq, 0)
	return network.Sample{
		Seq:           seq,
		Timestamp:     ts,
		ElapsedMs:     seq * 1000,
		InterfaceName: "wlan0",
		Connectivity:  conn,
		Wireless: network.WirelessMetrics{
			Associated: conn != network.ConnOffline,
			RSSI:       network.OKInt(rssi, "dBm", "test", ts),
			BSSID:      network.OKString("AP-01", "test", ts),
		},
		Perf: network.PerfMetrics{
			GatewayIP:  network.OKString("GW-01", "test", ts),
			GatewayRTT: network.OKFloat(gw, "ms", "test", ts),
			ExternalRTT: func() network.FloatMetric {
				if ext < 0 {
					return network.MissingFloat("ms", "test", network.StatusTimeout, "timeout", ts)
				}
				return network.OKFloat(ext, "ms", "test", ts)
			}(),
		},
	}
}

func TestDetectorDebounceAndHysteresis(t *testing.T) {
	cfg := config.Default().Thresholds
	d := NewDetector("sess-1", cfg)

	// Single noisy weak RSSI sample must NOT trigger weak_signal_start.
	if evs := d.Process(makeSample(1, -78, 2.0, 12.0, network.ConnOnline)); len(evs) != 0 {
		t.Fatalf("single noisy sample should be debounced, got %+v", evs)
	}
	// Back to healthy resets streak.
	if evs := d.Process(makeSample(2, -55, 2.0, 12.0, network.ConnOnline)); len(evs) != 0 {
		t.Fatalf("unexpected events after recovery: %+v", evs)
	}

	// Three consecutive weak RSSI samples trigger weak_signal_start once.
	var triggered int
	for seq := int64(3); seq <= 8; seq++ {
		for _, ev := range d.Process(makeSample(seq, -76, 2.0, 12.0, network.ConnOnline)) {
			if ev.Type == "weak_signal_start" {
				triggered++
			}
		}
	}
	if triggered != 1 {
		t.Fatalf("expected exactly 1 weak_signal_start without spamming, got %d", triggered)
	}

	// Oscillating around -70 dBm (above -72 warn, below -67 clear) must NOT end or re-trigger!
	for seq := int64(9); seq <= 12; seq++ {
		if evs := d.Process(makeSample(seq, -70, 2.0, 12.0, network.ConnOnline)); len(evs) != 0 {
			t.Fatalf("expected hysteresis to suppress events at -70 dBm, got %+v", evs)
		}
	}

	// Crossing clear threshold (-65 dBm) for 3 samples triggers weak_signal_end.
	var ended int
	for seq := int64(13); seq <= 15; seq++ {
		for _, ev := range d.Process(makeSample(seq, -65, 2.0, 12.0, network.ConnOnline)) {
			if ev.Type == "weak_signal_end" {
				ended++
			}
		}
	}
	if ended != 1 {
		t.Fatalf("expected 1 weak_signal_end, got %d", ended)
	}
}

func TestDetectorOutageRoamAndPacketLoss(t *testing.T) {
	cfg := config.Default().Thresholds
	d := NewDetector("sess-2", cfg)

	d.Process(makeSample(1, -50, 2.0, 12.0, network.ConnOnline))

	// Roam
	s2 := makeSample(2, -52, 2.0, 12.0, network.ConnOnline)
	s2.Wireless.BSSID.Value = "AP-02"
	evs := d.Process(s2)
	if len(evs) != 1 || evs[0].Type != "ap_roam" {
		t.Fatalf("expected ap_roam, got %+v", evs)
	}

	// Outage for 4 seconds
	var lostEv, restoredEv *network.Event
	d2 := NewDetector("sess-3", cfg)
	d2.Process(makeSample(1, -50, 2.0, 12.0, network.ConnOnline))
	for seq := int64(2); seq <= 5; seq++ {
		s := makeSample(seq, -85, 0, -1, network.ConnOffline)
		s.Perf.GatewayRTT = network.MissingFloat("ms", "test", network.StatusTimeout, "timeout", s.Timestamp)
		for _, ev := range d2.Process(s) {
			if ev.Type == "connection_loss" {
				copyEv := ev
				lostEv = &copyEv
			}
		}
	}
	for _, ev := range d2.Process(makeSample(6, -50, 2.0, 12.0, network.ConnOnline)) {
		if ev.Type == "connection_restored" {
			copyEv := ev
			restoredEv = &copyEv
		}
	}
	if lostEv == nil || restoredEv == nil {
		t.Fatalf("expected connection_loss and connection_restored, got lost=%v restored=%v", lostEv, restoredEv)
	}
	if restoredEv.DurationMs != 2000 { // seq 4 (after 3 offline samples: 2,3,4) -> restored at seq 6 -> 2000ms
		t.Fatalf("expected 2000ms outage duration, got %d ms", restoredEv.DurationMs)
	}
}

func TestDetectorUnavailableProbesNeverCountAsPacketLoss(t *testing.T) {
	cfg := config.Default().Thresholds
	d := NewDetector("sess-4", cfg)

	for seq := int64(1); seq <= 10; seq++ {
		s := makeSample(seq, -50, 2.0, 12.0, network.ConnOnline)
		s.Perf.ExternalRTT = network.MissingFloat("ms", "none", network.StatusPermissionDenied, "denied", s.Timestamp)
		s.Perf.GatewayRTT = network.MissingFloat("ms", "none", network.StatusPermissionDenied, "denied", s.Timestamp)
		for _, ev := range d.Process(s) {
			if ev.Type == "packet_loss_start" {
				t.Fatalf("permission-denied probes must never trigger packet_loss_start: %+v", ev)
			}
		}
	}
}

func TestDetectorNetworkRoamGatewayAndLiveSeparation(t *testing.T) {
	cfg := config.Default().Thresholds
	d := NewDetector("sess-5", cfg)

	mkPair := func(seq int64, ssid, bssid, apAlias, gwIP, gwMAC, rAlias, liveSSID, liveBSSID, liveGW, liveGWMAC string) (network.Sample, network.Sample) {
		stored := makeSample(seq, -52, 2.0, 12.0, network.ConnOnline)
		stored.Wireless.SSID = network.OKString(ssid, "test", stored.Timestamp)
		stored.Wireless.BSSID = network.OKString(bssid, "test", stored.Timestamp)
		stored.Perf.GatewayIP = network.OKString(gwIP, "test", stored.Timestamp)
		stored.Perf.GatewayMAC = network.OKString(gwMAC, "test", stored.Timestamp)

		live := makeSample(seq, -52, 2.0, 12.0, network.ConnOnline)
		live.Wireless.SSID = network.OKString(liveSSID, "test", live.Timestamp)
		live.Wireless.BSSID = network.OKString(liveBSSID, "test", live.Timestamp)
		if apAlias != "" {
			live.Wireless.APAlias = network.OKString(apAlias, "manual", live.Timestamp)
		}
		live.Perf.GatewayIP = network.OKString(liveGW, "test", live.Timestamp)
		live.Perf.GatewayMAC = network.OKString(liveGWMAC, "test", live.Timestamp)
		if rAlias != "" {
			live.Perf.RouterAlias = network.OKString(rAlias, "manual", live.Timestamp)
		}
		return stored, live
	}

	st0, lv0 := mkPair(1, "NET-01", "AP-01", "Office AP", "GW-01", "MAC-01", "Core Router",
		"HomeFiber-5G", "00:15:6d:11:11:11", "192.168.1.1", "00:15:6d:aa:aa:aa")
	if evs := d.ProcessPair(st0, lv0); len(evs) != 0 {
		t.Fatalf("unexpected events on init: %+v", evs)
	}

	// Same GW IP (192.168.1.1 -> GW-01) but Gateway MAC changed + SSID changed + BSSID roamed
	st1, lv1 := mkPair(2, "NET-02", "AP-02", "Garage AP", "GW-01", "MAC-02", "Backup Router",
		"GuestNet", "00:15:6d:22:22:22", "192.168.1.1", "00:15:6d:bb:bb:bb")
	evs := d.ProcessPair(st1, lv1)

	types := map[string]network.Event{}
	for _, ev := range evs {
		types[ev.Type] = ev
	}
	if _, ok := types["network_change"]; !ok {
		t.Fatalf("expected network_change event on SSID transition, got %+v", evs)
	}
	if _, ok := types["ap_roam"]; !ok {
		t.Fatalf("expected ap_roam event on BSSID transition, got %+v", evs)
	}
	if _, ok := types["route_change"]; !ok {
		t.Fatalf("expected route_change event when gateway MAC changed with identical gateway IP, got %+v", evs)
	}

	// Ensure stored Message contains ONLY pseudonyms, never raw identifiers or aliases
	netEv := types["network_change"]
	if netEv.Message != "Wi-Fi network changed (NET-01 -> NET-02)" {
		t.Fatalf("unexpected stored network_change Message: %q", netEv.Message)
	}
	if netEv.LiveMessage != "Wi-Fi network changed (HomeFiber-5G -> GuestNet)" {
		t.Fatalf("unexpected live network_change LiveMessage: %q", netEv.LiveMessage)
	}

	roamEv := types["ap_roam"]
	if roamEv.Message != "Access point changed (AP-01 -> AP-02)" {
		t.Fatalf("unexpected stored ap_roam Message: %q", roamEv.Message)
	}
	if roamEv.LiveMessage != "Access point changed (Office AP [00:15:6d:11:11:11] -> Garage AP [00:15:6d:22:22:22])" {
		t.Fatalf("unexpected live ap_roam LiveMessage: %q", roamEv.LiveMessage)
	}

	gwEv := types["route_change"]
	if gwEv.Message != "Default gateway MAC changed on wlan0 (MAC-01 -> MAC-02)" {
		t.Fatalf("unexpected stored gateway MAC Message: %q", gwEv.Message)
	}
	if gwEv.LiveMessage != "Default gateway MAC changed on wlan0 (Core Router [00:15:6d:aa:aa:aa] -> Backup Router [00:15:6d:bb:bb:bb])" {
		t.Fatalf("unexpected live gateway MAC LiveMessage: %q", gwEv.LiveMessage)
	}
}
