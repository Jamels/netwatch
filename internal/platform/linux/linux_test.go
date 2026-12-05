package linux

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

func TestParseProcNetRoute(t *testing.T) {
	sample := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
enp0s3	00000000	0100A8C0	0003	0	0	100	00000000	0	0	0
wlan0	00000000	0101A8C0	0003	0	0	50	00000000	0	0	0
enp0s3	0000A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
`
	iface, gw, ok, err := ParseProcNetRoute(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected default route to be found")
	}
	if iface != "wlan0" || gw != "192.168.1.1" {
		t.Fatalf("expected lowest-metric default route wlan0 via 192.168.1.1, got %s via %s", iface, gw)
	}
}

func TestParseProcNetRouteVPNPointToPoint(t *testing.T) {
	sample := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
wg0	00000000	00000000	0001	0	0	10	00000000	0	0	0
`
	iface, gw, ok, err := ParseProcNetRoute(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if !ok || iface != "wg0" || gw != "" {
		t.Fatalf("expected p2p tunnel route wg0 with empty gateway, got ok=%v iface=%q gw=%q", ok, iface, gw)
	}
}

func TestParseIWLinkSurveyInfoAndScanDump(t *testing.T) {
	linkOut := `Connected to aa:bb:cc:dd:ee:ff (on wlan0)
	SSID: StudioWiFi
	freq: 5220.0
	RX: 120345 bytes (812 packets)
	TX: 94012 bytes (510 packets)
	signal: -52 dBm
	rx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2
	tx bitrate: 780.0 MBit/s HE-MCS 10 80MHz HE-NSS 2 HE-GI 0 HE-DCM 0
`
	ts := time.Now()
	wm := ParseIWLink(linkOut, "wlan0", ts)
	if !wm.Associated || wm.SSID.Value != "StudioWiFi" || wm.BSSID.Value != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected basic link fields: %+v", wm)
	}
	if wm.RSSI.Value != -52 || wm.Channel.Value != 44 || wm.Band.Value != "5 GHz" {
		t.Fatalf("unexpected RF fields: rssi=%+v ch=%+v band=%+v", wm.RSSI, wm.Channel, wm.Band)
	}
	if wm.TxRateMbps.Value != 780.0 || wm.RxRateMbps.Value != 866.7 || wm.ChannelWidthMHz.Value != 80 {
		t.Fatalf("unexpected rate/width fields: tx=%+v rx=%+v width=%+v", wm.TxRateMbps, wm.RxRateMbps, wm.ChannelWidthMHz)
	}
	if wm.Standard.Value != "802.11ax (Wi-Fi 6)" {
		t.Fatalf("expected Wi-Fi 6 standard, got %+v", wm.Standard)
	}
	if wm.NoiseFloor.Status != network.StatusUnsupported {
		t.Fatalf("expected unsupported noise floor from iw link alone, got %+v", wm.NoiseFloor)
	}

	surveyOut := `Survey data from wlan0
	frequency:			5180 MHz
	noise:				-95 dBm
Survey data from wlan0
	frequency:			5220 MHz [in use]
	noise:				-91 dBm
	channel active time:		120 ms
`
	noise, ok := ParseIWSurvey(surveyOut, 5220)
	if !ok || noise != -91 {
		t.Fatalf("expected -91 dBm for freq 5220, got noise=%d ok=%v", noise, ok)
	}

	infoOut := `Interface wlan0
	ifindex 3
	wdev 0x1
	type managed
	channel 44 (5220 MHz), width: 80 MHz, center1: 5210 MHz
`
	ch, freq, width := ParseIWInfo(infoOut)
	if ch != 44 || freq != 5220 || width != 80 {
		t.Fatalf("unexpected iw info parse: ch=%d freq=%d width=%d", ch, freq, width)
	}

	scanOut := `BSS 11:22:33:44:55:66(on wlan0) -- associated
	freq: 5220
	signal: -51.00 dBm
	SSID: StudioWiFi
	HT capabilities:
	VHT capabilities:
	HE capabilities:
	* primary channel: 44
	* channel width: 80 MHz
BSS 66:55:44:33:22:11(on wlan0)
	freq: 2437
	signal: -74.00 dBm
	SSID: GuestNet
`
	aps := ParseIWScanDump(scanOut)
	if len(aps) != 2 {
		t.Fatalf("expected 2 nearby APs, got %d", len(aps))
	}
	if aps[0].Standard != "802.11ax (Wi-Fi 6)" || aps[0].ChannelWidthMHz != 80 || aps[1].Channel != 6 {
		t.Fatalf("unexpected nearby AP parse: %+v", aps)
	}
}

func TestLiveLinuxProviderOnVM(t *testing.T) {
	p := NewProvider()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ifaces, err := p.ListInterfaces(ctx)
	if err != nil {
		t.Fatalf("ListInterfaces failed: %v", err)
	}
	if len(ifaces) == 0 {
		t.Fatal("expected at least loopback interface")
	}

	route, err := p.DefaultRoute(ctx)
	if err != nil {
		t.Fatalf("DefaultRoute failed: %v", err)
	}
	if !route.Available || route.Interface == "" {
		t.Fatalf("expected active default route in Linux VM, got %+v", route)
	}

	wm, err := p.WirelessInfo(ctx, route.Interface)
	if err != nil {
		t.Fatalf("WirelessInfo failed: %v", err)
	}
	// On wired/virtual Linux VM, RSSI must NOT be fabricated.
	if wm.Associated && !wm.RSSI.Status.IsAvailable() {
		t.Fatalf("associated wireless must report valid RSSI: %+v", wm)
	}
	if !wm.Associated && wm.RSSI.Status.IsAvailable() {
		t.Fatalf("unassociated or wired interface must not fabricate RSSI: %+v", wm)
	}

	caps := p.Capabilities(ctx, route.Interface)
	if caps.OS != "linux" || len(caps.Items) == 0 {
		t.Fatalf("unexpected Capabilities report: %+v", caps)
	}
}

func TestParseProcNetARPAndIPNeigh(t *testing.T) {
	arpSample := `IP address       HW type     Flags       HW address            Mask     Device
192.168.0.1      0x1         0x0         00:00:00:00:00:00     *        wlan0
192.168.0.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        wlan0
192.168.0.1      0x1         0x2         5a:c3:3c:28:67:08     *        enp0s3
192.168.0.254    0x1         0x2         11:22:33:44:55:66     *        enp0s3
`
	mac, ok, err := ParseProcNetARP(strings.NewReader(arpSample), "192.168.0.1", "enp0s3")
	if err != nil {
		t.Fatal(err)
	}
	if !ok || mac != "5a:c3:3c:28:67:08" {
		t.Fatalf("expected 5a:c3:3c:28:67:08 for enp0s3, got (%q, %v)", mac, ok)
	}
	macW, okW, _ := ParseProcNetARP(strings.NewReader(arpSample), "192.168.0.1", "wlan0")
	if !okW || macW != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("expected aa:bb:cc:dd:ee:01 ignoring 0x0 entry, got (%q, %v)", macW, okW)
	}

	neighOut := `fe80::1 dev enp0s3 lladdr 00:15:6D:11:22:33 router REACHABLE`
	nmac, nok := ParseIPNeigh(neighOut, "fe80::1")
	if !nok || nmac != "00:15:6d:11:22:33" {
		t.Fatalf("expected 00:15:6d:11:22:33 from ip neigh, got (%q, %v)", nmac, nok)
	}
}

func TestParseIWScanSecurity(t *testing.T) {
	scanOut := `BSS 11:22:33:44:55:66(on wlan0) -- associated
	freq: 5220
	capability: ESS Privacy ShortPreamble SpectrumMgmt (0x1531)
	SSID: CorpWiFi
	RSN: * Version: 1
		* Authentication suites: IEEE 802.1X
BSS 66:55:44:33:22:11(on wlan0)
	freq: 5745
	capability: ESS Privacy (0x0011)
	SSID: HomeMesh
	RSN: * Version: 1
		* Authentication suites: PSK SAE
BSS aa:aa:aa:bb:bb:cc(on wlan0)
	freq: 2437
	capability: ESS (0x0401)
	SSID: CafeOpen
`
	sec1, ok1 := ParseIWScanSecurity(scanOut, "11:22:33:44:55:66")
	if !ok1 || sec1 != "WPA2 Enterprise" {
		t.Fatalf("expected WPA2 Enterprise, got (%q, %v)", sec1, ok1)
	}
	sec2, ok2 := ParseIWScanSecurity(scanOut, "66:55:44:33:22:11")
	if !ok2 || sec2 != "WPA2/WPA3 Transition" {
		t.Fatalf("expected WPA2/WPA3 Transition, got (%q, %v)", sec2, ok2)
	}
	sec3, ok3 := ParseIWScanSecurity(scanOut, "aa:aa:aa:bb:bb:cc")
	if !ok3 || sec3 != "Open" {
		t.Fatalf("expected Open, got (%q, %v)", sec3, ok3)
	}
}
