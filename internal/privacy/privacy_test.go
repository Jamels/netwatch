package privacy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

func TestPseudonymizerDeterministicAndRawToggle(t *testing.T) {
	p := NewPseudonymizer(false)

	ap1 := p.BSSID("AA:BB:CC:DD:EE:01")
	ap1Again := p.BSSID("aa:bb:cc:dd:ee:01")
	ap2 := p.BSSID("AA:BB:CC:DD:EE:02")

	if ap1 != "AP-01" || ap1Again != "AP-01" {
		t.Fatalf("expected deterministic AP-01, got %q and %q", ap1, ap1Again)
	}
	if ap2 != "AP-02" {
		t.Fatalf("expected AP-02, got %q", ap2)
	}

	if got := p.SSID("CorpSecretWiFi"); got != "NET-01" {
		t.Fatalf("expected NET-01, got %q", got)
	}
	if got := p.GatewayIP("192.168.1.1"); got != "GW-01" {
		t.Fatalf("expected GW-01, got %q", got)
	}
	if got := p.PublicIP("203.0.113.10"); got != "PUB-IP-01" {
		t.Fatalf("expected PUB-IP-01, got %q", got)
	}

	raw := NewPseudonymizer(true)
	if got := raw.BSSID("AA:BB:CC:DD:EE:01"); got != "AA:BB:CC:DD:EE:01" {
		t.Fatalf("expected raw BSSID when enabled, got %q", got)
	}
}

func TestSanitizeSampleRedactsSensitiveFields(t *testing.T) {
	now := time.Now()
	p := NewPseudonymizer(false)
	s := network.Sample{
		InterfaceName: "wlan0\x1b[31m",
		MarkerLabel:   "Office\x1b]0;pwn\x07",
		Wireless: network.WirelessMetrics{
			Interface:   network.OKString("wlan0", "nl80211", now),
			SSID:        network.OKString("HomeSecret", "nl80211", now),
			BSSID:       network.OKString("11:22:33:44:55:66", "nl80211", now),
			BSSIDVendor: network.OKString("Ubiquiti Inc", "oui-db", now),
			APAlias:     network.OKString("Hallway Ceiling AP", "manual", now),
			Security:    network.OKString("WPA3 Personal", "nl80211", now),
			NearbyAPs: []network.NearbyAP{
				{SSID: "NeighborNet", BSSID: "66:55:44:33:22:11", RSSI: -70},
			},
		},
		Perf: network.PerfMetrics{
			ActiveInterface: network.OKString("wlan0", "proc", now),
			GatewayIP:       network.OKString("192.168.0.1", "proc", now),
			GatewayMAC:      network.OKString("aa:bb:cc:dd:ee:ff", "/proc/net/arp", now),
			RouterVendor:    network.OKString("ASUS at 192.168.0.1", "upnp-igd", now),
			RouterModel:     network.OKString("RT-AX88U (aa:bb:cc:dd:ee:ff)", "upnp-igd", now),
			RouterAlias:     network.OKString("Basement Closet Router", "manual", now),
			TopologyNote:    "Gateway 192.168.0.1 MAC aa:bb:cc:dd:ee:ff",
			PublicIP:        network.OKString("198.51.100.42", "http", now),
			GatewayRTT:      network.MissingFloat("ms", "icmp", network.StatusError, "failed reaching 192.168.0.1 via 00:11:22:33:44:55", now),
		},
	}

	live := s.Clone()
	SanitizeSampleStrings(&live)
	if live.Wireless.SSID.Value != "HomeSecret" || live.Wireless.BSSID.Value != "11:22:33:44:55:66" {
		t.Fatalf("SanitizeSampleStrings must preserve live SSID/BSSID, got %+v", live.Wireless)
	}
	if live.InterfaceName != "wlan0" || live.MarkerLabel != "Office" {
		t.Fatalf("SanitizeSampleStrings failed to strip ANSI: iface=%q loc=%q", live.InterfaceName, live.MarkerLabel)
	}

	p.SanitizeSample(&s)

	if s.InterfaceName != "wlan0" {
		t.Fatalf("expected sanitized interface name, got %q", s.InterfaceName)
	}
	if s.MarkerLabel != "Office" {
		t.Fatalf("expected sanitized marker label, got %q", s.MarkerLabel)
	}
	if s.Wireless.SSID.Value != "NET-01" {
		t.Fatalf("expected NET-01, got %q", s.Wireless.SSID.Value)
	}
	if s.Wireless.BSSID.Value != "AP-01" {
		t.Fatalf("expected AP-01, got %q", s.Wireless.BSSID.Value)
	}
	if s.Wireless.APAlias.Value != "" || s.Wireless.APAlias.Status.IsAvailable() {
		t.Fatalf("expected AP alias redacted in default stored sample, got %+v", s.Wireless.APAlias)
	}
	if s.Wireless.Security.Value != "WPA3 Personal" || s.Wireless.BSSIDVendor.Value != "Ubiquiti Inc" {
		t.Fatalf("expected security/vendor preserved cleanly, got %+v", s.Wireless)
	}
	if s.Wireless.NearbyAPs[0].SSID != "NET-02" || s.Wireless.NearbyAPs[0].BSSID != "AP-02" {
		t.Fatalf("expected nearby AP redacted, got %+v", s.Wireless.NearbyAPs[0])
	}
	if s.Perf.GatewayIP.Value != "GW-01" {
		t.Fatalf("expected GW-01, got %q", s.Perf.GatewayIP.Value)
	}
	if s.Perf.GatewayMAC.Value != "MAC-01" {
		t.Fatalf("expected GatewayMAC redacted to MAC-01, got %q", s.Perf.GatewayMAC.Value)
	}
	if s.Perf.RouterAlias.Value != "" || s.Perf.RouterAlias.Status.IsAvailable() {
		t.Fatalf("expected RouterAlias redacted, got %+v", s.Perf.RouterAlias)
	}
	if strings.Contains(s.Perf.RouterVendor.Value, "192.168.0.1") || strings.Contains(s.Perf.RouterModel.Value, "aa:bb:cc:dd:ee:ff") || strings.Contains(s.Perf.TopologyNote, "192.168.0.1") {
		t.Fatalf("expected embedded IP/MAC redacted in UPnP/topology fields, got vendor=%q model=%q topo=%q",
			s.Perf.RouterVendor.Value, s.Perf.RouterModel.Value, s.Perf.TopologyNote)
	}
	if s.Perf.PublicIP.Value != "PUB-IP-01" {
		t.Fatalf("expected PUB-IP-01, got %q", s.Perf.PublicIP.Value)
	}
	if strings.Contains(s.Perf.GatewayRTT.Reason, "192.168.0.1") || strings.Contains(s.Perf.GatewayRTT.Reason, "00:11:22:33:44:55") {
		t.Fatalf("expected embedded IP/MAC redacted in reason, got %q", s.Perf.GatewayRTT.Reason)
	}
}

func TestSanitizeTerminalMarkdownFilenameAndOverwrite(t *testing.T) {
	termIn := "SSID\x1b[2J\x1b]2;title\x07\u202eEvil\x00"
	if got := SanitizeTerminal(termIn); got != "SSIDEevil"[0:4]+"Evil" {
		if got != "SSIDEvil" {
			t.Fatalf("expected SSIDEvil, got %q", got)
		}
	}

	mdIn := "# Heading | [link](http://x) `<script>`\nNewline"
	mdOut := SanitizeMarkdown(mdIn)
	if strings.Contains(mdOut, "\n") || strings.Contains(mdOut, "<script>") {
		t.Fatalf("unsafe markdown output: %q", mdOut)
	}
	if !strings.Contains(mdOut, `\|`) || !strings.Contains(mdOut, `\[`) {
		t.Fatalf("expected escaped markdown tokens, got %q", mdOut)
	}

	fn := SanitizeFilename("../../etc/passwd\x00evil name!")
	if strings.Contains(fn, "..") || strings.Contains(fn, "/") || strings.Contains(fn, `\`) {
		t.Fatalf("unsafe filename: %q", fn)
	}

	if got := SanitizeCSVCell("=CMD()"); !strings.HasPrefix(got, "'") {
		t.Fatalf("expected CSV formula prefix, got %q", got)
	}
	if got := SanitizeCSVCell("-48"); got != "-48" {
		t.Fatalf("expected negative number preserved, got %q", got)
	}

	dir := t.TempDir()
	existing := filepath.Join(dir, "report.md")
	if err := os.WriteFile(existing, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateOutputPath(existing, false); err == nil {
		t.Fatal("expected overwrite protection error when force=false")
	}
	if _, err := ValidateOutputPath(existing, true); err != nil {
		t.Fatalf("expected force=true to allow existing path, got %v", err)
	}
}
