package statistics

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

func TestSummarizeStatsPacketLossDenominatorAndRepeatedVisits(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	end1 := int64(2000)
	end2 := int64(4000)
	end3 := int64(5000)

	samples := []network.Sample{
		{Seq: 0, Timestamp: t0, ElapsedMs: 0, MarkerID: 1, MarkerLabel: "Office", Wireless: network.WirelessMetrics{RSSI: network.OKInt(-42, "dBm", "test", t0)}, Perf: network.PerfMetrics{GatewayRTT: network.OKFloat(2.0, "ms", "test", t0), ExternalRTT: network.OKFloat(10.0, "ms", "test", t0)}},
		{Seq: 1, Timestamp: t0.Add(time.Second), ElapsedMs: 1000, MarkerID: 1, MarkerLabel: "Office", Wireless: network.WirelessMetrics{RSSI: network.OKInt(-44, "dBm", "test", t0)}, Perf: network.PerfMetrics{GatewayRTT: network.OKFloat(3.0, "ms", "test", t0), ExternalRTT: network.OKFloat(12.0, "ms", "test", t0)}},
		{Seq: 2, Timestamp: t0.Add(2 * time.Second), ElapsedMs: 2000, MarkerID: 2, MarkerLabel: "Garage", Wireless: network.WirelessMetrics{RSSI: network.OKInt(-80, "dBm", "test", t0)}, Perf: network.PerfMetrics{GatewayRTT: network.OKFloat(40.0, "ms", "test", t0), ExternalRTT: network.MissingFloat("ms", "test", network.StatusTimeout, "timeout", t0)}},
		{Seq: 3, Timestamp: t0.Add(3 * time.Second), ElapsedMs: 3000, MarkerID: 2, MarkerLabel: "Garage", Wireless: network.WirelessMetrics{RSSI: network.OKInt(-82, "dBm", "test", t0)}, Perf: network.PerfMetrics{GatewayRTT: network.OKFloat(50.0, "ms", "test", t0), ExternalRTT: network.OKFloat(110.0, "ms", "test", t0)}},
		// Unsupported probe must NOT count as packet loss!
		{Seq: 4, Timestamp: t0.Add(4 * time.Second), ElapsedMs: 4000, MarkerID: 3, MarkerLabel: "Office", Wireless: network.WirelessMetrics{RSSI: network.OKInt(-46, "dBm", "test", t0)}, Perf: network.PerfMetrics{GatewayRTT: network.OKFloat(2.0, "ms", "test", t0), ExternalRTT: network.MissingFloat("ms", "none", network.StatusUnsupported, "disabled", t0)}},
	}

	data := network.SessionData{
		Session: network.Session{ID: "s1", Name: "home", Status: network.SessionCompleted, DurationMs: 5000, StartedAt: t0},
		Markers: []network.LocationMarker{
			{ID: 1, Label: "Office", VisitIndex: 1, ElapsedStartMs: 0, ElapsedEndMs: &end1},
			{ID: 2, Label: "Garage", VisitIndex: 1, ElapsedStartMs: 2000, ElapsedEndMs: &end2},
			{ID: 3, Label: "Office", VisitIndex: 2, ElapsedStartMs: 4000, ElapsedEndMs: &end3},
		},
		Samples: samples,
	}

	sum := Summarize(data)
	// External attempted = 4 (2 OK + 1 timeout + 1 OK), 1 unsupported skipped -> loss = 25.0% (1/4), NOT 20% or 40%!
	if !sum.ExternalLoss.HasData || sum.ExternalLoss.Attempted != 4 || sum.ExternalLoss.Lost != 1 || sum.ExternalLoss.Skipped != 1 {
		t.Fatalf("unexpected external loss calculation: %+v", sum.ExternalLoss)
	}
	if math.Abs(sum.ExternalLoss.LossPct-25.0) > 0.01 {
		t.Fatalf("expected 25.0%% loss, got %.2f%%", sum.ExternalLoss.LossPct)
	}
	if len(sum.Locations) != 2 || len(sum.Visits) != 3 {
		t.Fatalf("expected 2 aggregated locations and 3 visits, got %d locs / %d visits", len(sum.Locations), len(sum.Visits))
	}
	if sum.Locations[0].Label != "Office" || sum.Locations[0].VisitCount != 2 || sum.Locations[0].SampleCount != 3 {
		t.Fatalf("unexpected aggregated Office stats: %+v", sum.Locations[0])
	}
}

func TestCompareEmitsComparabilityWarnings(t *testing.T) {
	t0 := time.Now()
	a := network.SessionData{
		Session: network.Session{ID: "a", Name: "before", InterfaceName: "wlan0", IsDemo: false, RawIdentifiers: false},
		Config:  network.SessionConfig{IntervalMs: 1000, ExternalTarget: "1.1.1.1", ProbeMode: "icmp"},
		Markers: []network.LocationMarker{{ID: 1, Label: "Office", VisitIndex: 1}},
		Samples: []network.Sample{
			{Seq: 0, MarkerID: 1, MarkerLabel: "Office", Wireless: network.WirelessMetrics{RSSI: network.OKInt(-60, "dBm", "t", t0)}, Perf: network.PerfMetrics{ExternalRTT: network.OKFloat(20, "ms", "t", t0)}},
		},
	}
	b := network.SessionData{
		Session: network.Session{ID: "b", Name: "after", InterfaceName: "wlan1", IsDemo: true, RawIdentifiers: false},
		Config:  network.SessionConfig{IntervalMs: 2000, ExternalTarget: "8.8.8.8", ProbeMode: "tcp"},
		Markers: []network.LocationMarker{{ID: 1, Label: "Office", VisitIndex: 1}},
		Samples: []network.Sample{
			{Seq: 0, MarkerID: 1, MarkerLabel: "Office", Wireless: network.WirelessMetrics{RSSI: network.OKInt(-48, "dBm", "t", t0)}, Perf: network.PerfMetrics{ExternalRTT: network.OKFloat(12, "ms", "t", t0)}},
		},
	}

	comp := Compare(a, b)
	if comp.RSSIDeltaDBm == nil || math.Abs(*comp.RSSIDeltaDBm-12.0) > 0.01 {
		t.Fatalf("expected +12 dBm improvement, got %v", comp.RSSIDeltaDBm)
	}
	if len(comp.SharedLocations) != 1 || comp.SharedLocations[0].Label != "Office" {
		t.Fatalf("unexpected shared locations: %+v", comp.SharedLocations)
	}
	joined := strings.Join(comp.Warnings, " | ")
	for _, substr := range []string{"synthetic demo", "External probe targets differ", "Sampling intervals differ", "Pseudonyms"} {
		if !strings.Contains(joined, substr) {
			t.Fatalf("expected warning mentioning %q, got: %s", substr, joined)
		}
	}
}

func TestSummarizeNetworkIdentificationAndChangeCounts(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)
	samples := []network.Sample{
		{
			Seq: 0, ElapsedMs: 0, Timestamp: t0,
			Wireless: network.WirelessMetrics{
				SSID:        network.OKString("HomeNet", "corewlan", t0),
				BSSID:       network.OKString("AP-01", "corewlan", t0),
				BSSIDVendor: network.OKString("Ubiquiti Inc", "ieee-oui", t0),
				Security:    network.OKString("WPA3", "corewlan", t0),
			},
			Perf: network.PerfMetrics{
				GatewayIP:    network.OKString("GW-01", "route", t0),
				RouterVendor: network.OKString("Unknown", "ieee-oui", t0),
				RouterModel:  network.MissingString("upnp", network.StatusUnsupported, "disabled", t0),
			},
		},
		{
			Seq: 1, ElapsedMs: 1000, Timestamp: t0.Add(time.Second),
			Wireless: network.WirelessMetrics{
				SSID:        network.OKString("HomeNet", "corewlan", t0),
				BSSID:       network.OKString("AP-02", "corewlan", t0),
				BSSIDVendor: network.OKString("Ubiquiti Inc", "ieee-oui", t0),
				Security:    network.MissingString("corewlan", network.StatusUnavailable, "n/a", t0),
			},
			Perf: network.PerfMetrics{
				GatewayIP:    network.OKString("GW-01", "route", t0),
				RouterVendor: network.OKString("ASUSTeK", "upnp", t0),
				RouterModel:  network.OKString("RT-AX88U", "upnp", t0),
			},
		},
		{
			Seq: 2, ElapsedMs: 2000, Timestamp: t0.Add(2 * time.Second),
			Wireless: network.WirelessMetrics{
				SSID:        network.OKString("GuestNet", "corewlan", t0),
				BSSID:       network.OKString("AP-03", "corewlan", t0),
				BSSIDVendor: network.MissingString("ieee-oui", network.StatusUnavailable, "laa", t0),
				Security:    network.OKString("WPA2", "corewlan", t0),
			},
			Perf: network.PerfMetrics{
				GatewayIP:    network.OKString("GW-02", "route", t0),
				RouterVendor: network.OKString("Netgear", "ieee-oui", t0),
				RouterModel:  network.MissingString("upnp", network.StatusUnavailable, "none", t0),
			},
		},
	}
	data := network.SessionData{
		Session: network.Session{ID: "s-id", Name: "id-test", StartedAt: t0, DurationMs: 2000},
		Samples: samples,
		Events: []network.Event{
			{Type: "ap_roam", ElapsedMs: 1000},
			{Type: "network_change", ElapsedMs: 2000},
			{Type: "route_change", ElapsedMs: 2000},
		},
	}
	sum := Summarize(data)
	if sum.RoamCount != 1 || sum.NetworkChangeCount != 1 || sum.GatewayChangeCount != 1 {
		t.Fatalf("unexpected change counts: roam=%d net=%d gw=%d", sum.RoamCount, sum.NetworkChangeCount, sum.GatewayChangeCount)
	}
	if strings.Join(sum.ObservedSSIDs, ",") != "HomeNet,GuestNet" {
		t.Fatalf("unexpected ObservedSSIDs: %v", sum.ObservedSSIDs)
	}
	if strings.Join(sum.ObservedSecurity, ",") != "WPA3,WPA2" {
		t.Fatalf("unexpected ObservedSecurity: %v", sum.ObservedSecurity)
	}
	if strings.Join(sum.ObservedAPVendors, ",") != "Ubiquiti Inc" {
		t.Fatalf("unexpected ObservedAPVendors: %v", sum.ObservedAPVendors)
	}
	if strings.Join(sum.ObservedGateways, ",") != "GW-01,GW-02" {
		t.Fatalf("unexpected ObservedGateways: %v", sum.ObservedGateways)
	}
	if strings.Join(sum.ObservedRouters, ",") != "ASUSTeK / RT-AX88U [upnp],Netgear [ieee-oui]" {
		t.Fatalf("unexpected ObservedRouters: %v", sum.ObservedRouters)
	}
}

func TestSignalDistributionCorrelationsAndAnalyzeTrends(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	var samples []network.Sample
	for i := 0; i < 12; i++ {
		rssi := -45 - i*3 // -45 down to -78
		gw := 2.0 + float64(i)*3.0
		ext := 12.0 + float64(i)*4.0
		lbl := "Office"
		if rssi < -72 {
			lbl = "Garage"
		}
		samples = append(samples, network.Sample{
			Seq: int64(i), ElapsedMs: int64(i) * 1000, Timestamp: t0.Add(time.Duration(i) * time.Second),
			MarkerLabel: lbl,
			Wireless:    network.WirelessMetrics{RSSI: network.OKInt(rssi, "dBm", "test", t0)},
			Perf: network.PerfMetrics{
				GatewayRTT:  network.OKFloat(gw, "ms", "test", t0),
				ExternalRTT: network.OKFloat(ext, "ms", "test", t0),
			},
		})
	}
	sd := network.SessionData{
		Session: network.Session{ID: "s-corr", Name: "corr", StartedAt: t0, InterfaceName: "wlan0"},
		Config:  network.SessionConfig{ExternalTarget: "1.1.1.1"},
		Samples: samples,
	}
	sum := Summarize(sd)
	if sum.SignalDist.TotalOK != 12 || sum.SignalDist.GoodCount == 0 || sum.SignalDist.WeakCount == 0 {
		t.Fatalf("unexpected signal distribution: %+v", sum.SignalDist)
	}
	if len(sum.SignalBuckets) != 3 {
		t.Fatalf("expected 3 signal buckets, got %d", len(sum.SignalBuckets))
	}
	if len(sum.Correlations) != 3 || !sum.Correlations[0].Available || sum.Correlations[0].PearsonR > -0.9 {
		t.Fatalf("expected strong negative RSSI-vs-GW correlation, got %+v", sum.Correlations)
	}
	var garageHealth string
	for _, loc := range sum.Locations {
		if loc.Label == "Garage" {
			garageHealth = loc.HealthStatus
		}
	}
	if garageHealth == "" || garageHealth == "healthy" {
		t.Fatalf("expected Garage flagged as degraded/weak_coverage, got %q", garageHealth)
	}

	// Trend regression test: baseline -50 dBm / 15 ms -> latest -65 dBm / 45 ms
	mkSess := func(id string, at time.Time, rssi int, ext float64) network.SessionData {
		return network.SessionData{
			Session: network.Session{ID: id, Name: id, StartedAt: at, InterfaceName: "wlan0"},
			Config:  network.SessionConfig{ExternalTarget: "1.1.1.1"},
			Samples: []network.Sample{{
				Seq: 0, Timestamp: at,
				Wireless: network.WirelessMetrics{RSSI: network.OKInt(rssi, "dBm", "test", at)},
				Perf:     network.PerfMetrics{ExternalRTT: network.OKFloat(ext, "ms", "test", at)},
			}},
		}
	}
	rep := AnalyzeTrends([]network.SessionData{
		mkSess("s1", t0, -50, 15.0),
		mkSess("s2", t0.Add(time.Hour), -51, 16.0),
		mkSess("s3", t0.Add(2*time.Hour), -65, 45.0),
	})
	if len(rep.Regressions) < 2 {
		t.Fatalf("expected RSSI and External P95 regressions, got %+v", rep)
	}
}
