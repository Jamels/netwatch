package darwin

import (
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

func TestSnapshotToWirelessMetricsAuthorizedAndRedacted(t *testing.T) {
	ts := time.Now()
	auth := SnapshotToWirelessMetrics(CoreWLANSnapshot{
		InterfaceName:  "en0",
		PowerOn:        true,
		ServiceActive:  true,
		Associated:     true,
		SSID:           "HomeNet",
		BSSID:          "AA:BB:CC:11:22:33",
		RSSI:           -49,
		Noise:          -92,
		TransmitRate:   1200,
		ChannelNumber:  36,
		ChannelBand:    2,
		ChannelWidth:   3,
		PHYMode:        6,
		Security:       11, // WPA3 Personal
		HasSecurity:    true,
		LocationStatus: 3, // kCLAuthorizationStatusAuthorizedAlways
	}, "corewlan", ts)

	if !auth.Associated || auth.SSID.Value != "HomeNet" || auth.BSSID.Value != "aa:bb:cc:11:22:33" {
		t.Fatalf("unexpected authorized CoreWLAN mapping: %+v", auth)
	}
	if auth.Security.Status != network.StatusOK || auth.Security.Value != "WPA3 Personal" {
		t.Fatalf("expected WPA3 Personal security, got %+v", auth.Security)
	}
	if auth.SNR.Value != 43 || auth.Band.Value != "5 GHz" || auth.ChannelWidthMHz.Value != 80 {
		t.Fatalf("unexpected RF/channel metrics: snr=%+v band=%+v width=%+v", auth.SNR, auth.Band, auth.ChannelWidthMHz)
	}
	if auth.Standard.Value != "802.11ax (Wi-Fi 6)" {
		t.Fatalf("expected Wi-Fi 6, got %+v", auth.Standard)
	}

	// Open network (Security == 0 with HasSecurity == true) vs unset (HasSecurity == false)
	openNet := SnapshotToWirelessMetrics(CoreWLANSnapshot{
		InterfaceName:  "en0",
		PowerOn:        true,
		Associated:     true,
		RSSI:           -60,
		Security:       0,
		HasSecurity:    true,
		LocationStatus: 0, // Location denied still allows security + RSSI
	}, "corewlan", ts)
	if !openNet.Security.Status.IsAvailable() || openNet.Security.Value != "Open" {
		t.Fatalf("expected Security=0 with HasSecurity=true to report Open, got %+v", openNet.Security)
	}

	// Without Location Services permission, RSSI/Noise/Security remain valid while SSID/BSSID report StatusPermissionDenied.
	denied := SnapshotToWirelessMetrics(CoreWLANSnapshot{
		InterfaceName:  "en0",
		PowerOn:        true,
		ServiceActive:  true,
		Associated:     true,
		RSSI:           -55,
		Noise:          -91,
		TransmitRate:   866,
		ChannelNumber:  44,
		ChannelBand:    2,
		ChannelWidth:   3,
		PHYMode:        5,
		Security:       13, // WPA2/WPA3 Transition
		HasSecurity:    true,
		LocationStatus: 0, // NotDetermined
	}, "corewlan", ts)

	if !denied.RSSI.Status.IsAvailable() || denied.SNR.Value != 36 {
		t.Fatalf("expected RSSI/SNR to still work when Location denied, got rssi=%+v snr=%+v", denied.RSSI, denied.SNR)
	}
	if !denied.Security.Status.IsAvailable() || denied.Security.Value != "WPA2/WPA3 Transition" {
		t.Fatalf("expected security preserved when Location denied, got %+v", denied.Security)
	}
	if denied.SSID.Status != network.StatusPermissionDenied || denied.BSSID.Status != network.StatusPermissionDenied {
		t.Fatalf("expected StatusPermissionDenied for redacted SSID/BSSID, got ssid=%+v bssid=%+v", denied.SSID, denied.BSSID)
	}
}

func TestParseMacOSSPProfiler(t *testing.T) {
	payload := []byte(`{
		"SPAirPortDataType": [{
			"spairport_airport_interfaces": [{
				"_name": "en0",
				"spairport_status_information": "spairport_status_connected",
				"spairport_current_network_information": {
					"_name": "<redacted>",
					"spairport_network_bssid": "<redacted>",
					"spairport_network_phymode": "802.11ax",
					"spairport_security_mode": "spairport_security_mode_wpa3_transition",
					"spairport_network_channel": "44 (5 GHz, 80 MHz)",
					"spairport_signal_noise": "-54 dBm / -92 dBm",
					"spairport_network_rate": 1200
				}
			}]
		}]
	}`)
	wm, err := ParseMacOSSPProfiler(payload, "en0", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !wm.Associated || wm.RSSI.Value != -54 || wm.NoiseFloor.Value != -92 || wm.SNR.Value != 38 {
		t.Fatalf("unexpected SPProfiler RF parse: %+v", wm)
	}
	if wm.Security.Value != "WPA2/WPA3 Transition" {
		t.Fatalf("expected WPA2/WPA3 Transition from spairport_security_mode, got %+v", wm.Security)
	}
	if wm.SSID.Status != network.StatusPermissionDenied || wm.BSSID.Status != network.StatusPermissionDenied {
		t.Fatalf("expected redacted tokens mapped to StatusPermissionDenied, got ssid=%+v bssid=%+v", wm.SSID, wm.BSSID)
	}
	if wm.Channel.Value != 44 || wm.Band.Value != "5 GHz" || wm.ChannelWidthMHz.Value != 80 {
		t.Fatalf("unexpected channel parse: ch=%+v band=%+v width=%+v", wm.Channel, wm.Band, wm.ChannelWidthMHz)
	}
}

func TestParseMacOSARPAndSecurityEnum(t *testing.T) {
	arpOut := "? (192.168.1.2) at (incomplete) on en0 ifscope [ethernet]\n" +
		"? (192.168.1.1) at a4:2b:8c:1:2:f on en0 ifscope [ethernet]\n"
	mac, ok := ParseMacOSARP(arpOut, "192.168.1.1")
	if !ok || mac != "a4:2b:8c:01:02:0f" {
		t.Fatalf("expected normalized single-digit MAC a4:2b:8c:01:02:0f, got (%q, %v)", mac, ok)
	}
	if _, ok := ParseMacOSARP(arpOut, "192.168.1.2"); ok {
		t.Fatal("expected incomplete ARP entry ignored")
	}

	if got := cwSecurityString(14); got != "OWE (Enhanced Open)" {
		t.Fatalf("expected OWE (Enhanced Open), got %q", got)
	}
	if got := cwSecurityString(-1); got != "" {
		t.Fatalf("expected empty for negative enum, got %q", got)
	}
}
