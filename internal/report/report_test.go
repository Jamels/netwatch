package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/statistics"
	"github.com/Jamels/netwatch/internal/transparency"
)

func fixtureSession() network.SessionData {
	t0 := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	end1 := int64(2000)
	end2 := int64(4000)
	return network.SessionData{
		Session: network.Session{
			ID:             "nw-test-01",
			Name:           "Office | <script>\n# Bad",
			Mode:           network.ModeSurvey,
			Status:         network.SessionCompleted,
			InterfaceName:  "wlan0",
			OS:             "linux",
			Arch:           "amd64",
			AppVersion:     "0.1.0",
			StartedAt:      t0,
			DurationMs:     4000,
			SampleCount:    3,
		},
		Config: network.SessionConfig{
			IntervalMs:     1000,
			DNSIntervalMs:  5000,
			ProbeTimeoutMs: 800,
			ProbeMode:      "icmp",
			ExternalTarget:        "1.1.1.1",
			DNSTarget:             "example.com",
			UPnPDiscoveryEnabled: true,
		},
		Markers: []network.LocationMarker{
			{ID: 1, Label: "Office", VisitIndex: 1, ElapsedStartMs: 0, ElapsedEndMs: &end1},
			{ID: 2, Label: "Garage", VisitIndex: 1, ElapsedStartMs: 2000, ElapsedEndMs: &end2},
		},
		Samples: []network.Sample{
			{
				Seq: 0, Timestamp: t0, ElapsedMs: 0, MarkerID: 1, MarkerLabel: "Office", InterfaceName: "wlan0", Connectivity: network.ConnOnline,
				Wireless: network.WirelessMetrics{
					Associated:  true,
					SSID:        network.OKString("NET-01", "nl80211", t0),
					BSSID:       network.OKString("AP-01", "nl80211", t0),
					BSSIDVendor: network.OKString("Ubiquiti Inc", "ieee-oui", t0),
					APAlias:     network.OKString("Office AP", "alias", t0),
					Security:    network.OKString("WPA3", "nl80211", t0),
					RSSI:        network.OKInt(-44, "dBm", "nl80211", t0),
				},
				Perf: network.PerfMetrics{
					GatewayIP:    network.OKString("GW-01", "proc", t0),
					GatewayMAC:   network.OKString("MAC-01", "arp", t0),
					RouterVendor: network.OKString("ASUSTeK", "upnp", t0),
					RouterModel:  network.OKString("RT-AX88U<script>", "upnp", t0),
					RouterAlias:  network.OKString("Main Router", "alias", t0),
					TopologyNote: "Separate AP and router (AP vendor differs from router)",
					GatewayRTT:   network.OKFloat(2.1, "ms", "icmp-ping", t0),
					ExternalRTT:  network.OKFloat(12.3, "ms", "icmp-ping", t0),
				},
			},
			{
				Seq: 1, Timestamp: t0.Add(time.Second), ElapsedMs: 1000, MarkerID: 1, MarkerLabel: "Office", InterfaceName: "wlan0", Connectivity: network.ConnOnline,
				Wireless: network.WirelessMetrics{
					Associated:  true,
					SSID:        network.OKString("NET-01", "nl80211", t0),
					BSSID:       network.OKString("AP-01", "nl80211", t0),
					BSSIDVendor: network.OKString("Ubiquiti Inc", "ieee-oui", t0),
					Security:    network.OKString("WPA3", "nl80211", t0),
					RSSI:        network.OKInt(-48, "dBm", "nl80211", t0),
				},
				Perf: network.PerfMetrics{
					GatewayIP:    network.OKString("GW-01", "proc", t0),
					GatewayMAC:   network.OKString("MAC-01", "arp", t0),
					RouterVendor: network.OKString("ASUSTeK", "upnp", t0),
					RouterModel:  network.OKString("RT-AX88U<script>", "upnp", t0),
					GatewayRTT:   network.OKFloat(2.4, "ms", "icmp-ping", t0),
					ExternalRTT:  network.OKFloat(13.1, "ms", "icmp-ping", t0),
				},
			},
			{
				Seq: 2, Timestamp: t0.Add(2 * time.Second), ElapsedMs: 2000, MarkerID: 2, MarkerLabel: "Garage", InterfaceName: "wlan0", Connectivity: network.ConnDegraded,
				Wireless: network.WirelessMetrics{
					Associated:  true,
					SSID:        network.OKString("NET-01", "nl80211", t0),
					BSSID:       network.OKString("AP-02", "nl80211", t0),
					BSSIDVendor: network.OKString("Ubiquiti Inc", "ieee-oui", t0),
					Security:    network.OKString("WPA3", "nl80211", t0),
					RSSI:        network.OKInt(-81, "dBm", "nl80211", t0),
				},
				Perf: network.PerfMetrics{
					GatewayIP:    network.OKString("GW-01", "proc", t0),
					GatewayMAC:   network.OKString("MAC-01", "arp", t0),
					RouterVendor: network.OKString("ASUSTeK", "upnp", t0),
					RouterModel:  network.OKString("RT-AX88U<script>", "upnp", t0),
					GatewayRTT:   network.OKFloat(45.0, "ms", "icmp-ping", t0),
					ExternalRTT:  network.MissingFloat("ms", "icmp-ping", network.StatusTimeout, "timeout", t0),
				},
			},
		},
		Events: []network.Event{
			{ID: 1, SessionID: "nw-test-01", ElapsedMs: 2000, Severity: network.SeverityRoam, Type: "ap_roam", Message: "Access point changed (AP-01 -> AP-02)", MarkerLabel: "Garage"},
			{ID: 2, SessionID: "nw-test-01", ElapsedMs: 2000, Severity: network.SeverityInfo, Type: "network_change", Message: "Network changed", MarkerLabel: "Garage"},
			{ID: 3, SessionID: "nw-test-01", ElapsedMs: 2000, Severity: network.SeverityWarn, Type: "route_change", Message: "Gateway changed", MarkerLabel: "Garage"},
		},
	}
}

func TestMarkdownSectionsAndInjectionSanitization(t *testing.T) {
	data := fixtureSession()
	sum := statistics.Summarize(data)
	md := RenderMarkdown(data, sum, MarkdownOptions{BundleMode: false})

	for _, sec := range []string{
		"# NetWatch Survey Report",
		"## Measurement Configuration",
		"UPnP Discovery:",
		"## Overall Connectivity Summary",
		"**Network Changes:** 1",
		"**Gateway Changes:** 1",
		"**Observed Networks (SSID):** `NET-01`",
		"**Wi-Fi Security:** `WPA3`",
		"**Observed AP Makers:** Ubiquiti Inc",
		"**Observed Gateways:** `GW-01`",
		"**Observed Router Hardware:**",
		"## Location Summary",
		"## Signal and Latency Trends",
		"## Significant Events",
		"## Observations",
		"## Potential Explanations",
		"## Methodology and Limitations",
		"## Raw Data References",
	} {
		if !strings.Contains(md, sec) {
			t.Fatalf("missing required markdown section %q", sec)
		}
	}
	if strings.Contains(md, "<script>") {
		t.Fatal("raw HTML script tag leaked into Markdown")
	}
}

func TestExportBundleCSVJSONSVGAndOverwriteProtection(t *testing.T) {
	data := fixtureSession()
	dir := t.TempDir()

	// Standalone Markdown + overwrite protection
	mdPath := filepath.Join(dir, "survey.md")
	if _, err := Export(data, "markdown", mdPath, false); err != nil {
		t.Fatal(err)
	}
	if _, err := Export(data, "markdown", mdPath, false); !errors.Is(err, privacy.ErrFileExists) {
		t.Fatalf("expected ErrFileExists without --force, got %v", err)
	}
	if _, err := Export(data, "markdown", mdPath, true); err != nil {
		t.Fatalf("expected overwrite with force=true, got %v", err)
	}

	// Bundle export -> verify all 6 required files, valid XML/SVG, valid CSV, valid JSON, and 0600 perms
	bundleDir := filepath.Join(dir, "my-bundle")
	if _, err := Export(data, "bundle", bundleDir, false); err != nil {
		t.Fatal(err)
	}

	expected := []string{"report.md", "samples.csv", "events.json", "signal-history.svg", "latency-history.svg", "metadata.json"}
	for _, fn := range expected {
		full := filepath.Join(bundleDir, fn)
		info, err := os.Stat(full)
		if err != nil {
			t.Fatalf("missing bundle file %s: %v", fn, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions on %s, got %o", fn, info.Mode().Perm())
		}
	}

	// Validate CSV including new identification and topology columns
	csvBytes, _ := os.ReadFile(filepath.Join(bundleDir, "samples.csv"))
	recs, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil || len(recs) != 4 {
		t.Fatalf("unexpected CSV rows=%d err=%v", len(recs), err)
	}
	header := strings.Join(recs[0], ",")
	for _, col := range []string{
		"wifi_security", "ap_vendor", "ap_vendor_source", "ap_alias",
		"gw_mac", "router_vendor", "router_vendor_source",
		"router_model", "router_model_source", "router_alias",
		"is_vpn", "topology_note",
	} {
		if !strings.Contains(header, col) {
			t.Fatalf("expected CSV column %q in header %q", col, header)
		}
	}
	if len(recs[1]) != len(recs[0]) {
		t.Fatalf("CSV row column mismatch: header=%d row=%d", len(recs[0]), len(recs[1]))
	}
	row1 := strings.Join(recs[1], ",")
	for _, expectedVal := range []string{"WPA3", "Ubiquiti Inc", "ieee-oui", "Office AP", "MAC-01", "ASUSTeK", "Main Router"} {
		if !strings.Contains(row1, expectedVal) {
			t.Fatalf("expected %q in first CSV row: %s", expectedVal, row1)
		}
	}

	// Validate SVG XML parsing
	for _, svgName := range []string{"signal-history.svg", "latency-history.svg"} {
		svgBytes, _ := os.ReadFile(filepath.Join(bundleDir, svgName))
		var v any
		if err := xml.Unmarshal(svgBytes, &v); err != nil {
			t.Fatalf("invalid XML in %s: %v", svgName, err)
		}
	}

	// Validate JSON
	metaBytes, _ := os.ReadFile(filepath.Join(bundleDir, "metadata.json"))
	var meta MetadataExportJSON
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		t.Fatalf("invalid metadata.json: %v", err)
	}

	// Ethernet-only SVG must still produce valid XML with graceful message
	eth := fixtureSession()
	for i := range eth.Samples {
		eth.Samples[i].Wireless.RSSI = network.MissingInt("dBm", "interface-type", network.StatusUnsupported, "wired", time.Now())
	}
	ethSVG := RenderSignalSVG(eth, statistics.Summarize(eth))
	var v any
	if err := xml.Unmarshal([]byte(ethSVG), &v); err != nil || !strings.Contains(ethSVG, "No wireless RF") {
		t.Fatalf("invalid wired SVG fallback: err=%v", err)
	}
}

func TestExportDoesNotLeakRawIdentifiersWhenPseudonymized(t *testing.T) {
	t0 := time.Date(2026, 12, 4, 16, 0, 0, 0, time.UTC)
	p := privacy.NewPseudonymizer(false)
	rawSample := network.Sample{
		Seq: 0, Timestamp: t0, ElapsedMs: 0, InterfaceName: "wlan0", Connectivity: network.ConnOnline,
		Wireless: network.WirelessMetrics{
			Associated:  true,
			SSID:        network.OKString("SecretCorporateSSID", "nl80211", t0),
			BSSID:       network.OKString("00:11:22:33:44:55", "nl80211", t0),
			BSSIDVendor: network.OKString("Ubiquiti Inc", "ieee-oui", t0),
			APAlias:     network.OKString("SecretLabAP", "alias", t0),
			Security:    network.OKString("WPA3-Enterprise", "nl80211", t0),
		},
		Perf: network.PerfMetrics{
			GatewayIP:    network.OKString("192.168.77.1", "route", t0),
			GatewayMAC:   network.OKString("aa:bb:cc:dd:ee:ff", "arp", t0),
			RouterVendor: network.OKString("MikroTik", "ieee-oui", t0),
			RouterModel:  network.OKString("RB5009 via 192.168.77.1", "upnp", t0),
			RouterAlias:  network.OKString("SecretCoreRouter", "alias", t0),
			PublicIP:     network.OKString("203.0.113.42", "public-ip", t0),
		},
	}
	p.SanitizeSample(&rawSample)
	data := network.SessionData{
		Session: network.Session{
			ID: "nw-priv", Name: "privacy-test", Mode: network.ModeSurvey, Status: network.SessionCompleted,
			InterfaceName: "wlan0", OS: "linux", Arch: "amd64", RawIdentifiers: false, StartedAt: t0,
		},
		Samples: []network.Sample{rawSample},
	}
	sum := statistics.Summarize(data)
	md := RenderMarkdown(data, sum, MarkdownOptions{})
	var csvBuf bytes.Buffer
	if err := WriteSamplesCSV(&csvBuf, data.Samples); err != nil {
		t.Fatal(err)
	}
	combined := md + "\n" + csvBuf.String()
	for _, secret := range []string{"SecretCorporateSSID", "00:11:22:33:44:55", "192.168.77.1", "aa:bb:cc:dd:ee:ff", "203.0.113.42", "SecretLabAP", "SecretCoreRouter"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("raw identifier %q leaked into pseudonymized export", secret)
		}
	}
}

func TestRenderAuditTextFormattingAndCipherSpace(t *testing.T) {
	rep := transparency.AuditReport{
		ID:                "aud-1",
		Timestamp:         time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
		NetworkLabel:      "CafeGuest",
		InterfaceName:     "wlan0",
		PolicyFingerprint: "fp1234",
		Exposure: transparency.ExposureAssessment{
			OverallPosture:      "open_with_metadata_exposure",
			Level:               transparency.EvidenceObserved,
			Summary:             "External resolver reachable.",
			DNSVisibility:       "Standard unencrypted DNS queries go to local resolver.",
			TransportVisibility: "HTTPS traffic uses TLS.",
			IntermediaryStatus:  "No intercepting proxy detected.",
		},
		Findings: []transparency.Finding{
			{Level: transparency.EvidenceObserved, Category: "dns", Title: "Local resolver", Detail: "Configured via DHCP."},
			{Level: transparency.EvidenceInferred, Category: "portal", Title: "No captive portal", Detail: "HTTP 204 succeeded."},
			{Level: transparency.EvidenceTheoretical, Category: "metadata", Title: "SNI visible", Detail: "Server names may be observed by upstream relays."},
		},
		Protocols: []transparency.ProtocolProbeResult{
			{Name: "HTTPS", Target: "example.com", Port: 443, Status: "reachable", LatencyMs: 12.4, Level: transparency.EvidenceObserved},
		},
		TLS: []transparency.TLSCertAuditResult{
			{Target: "example.com:443", ChainVerified: true, InterceptionSuspect: false, CipherSuite: "TLS_AES_128_GCM_SHA256", Summary: "Certificate chain verified", Level: transparency.EvidenceObserved},
		},
	}

	txt := RenderAuditText(rep)
	if !strings.Contains(txt, "Certificate chain verified (TLS_AES_128_GCM_SHA256)") {
		t.Fatalf("expected space before cipher suite in audit text:\n%s", txt)
	}
	if !strings.Contains(txt, "Open with metadata exposure") {
		t.Fatalf("expected human-readable exposure posture in audit text:\n%s", txt)
	}
	if strings.Contains(strings.ToLower(txt), "epistemic") {
		t.Fatalf("unexpected jargon 'epistemic' in audit text:\n%s", txt)
	}
	for _, lvl := range []string{"[Observed", "[Inferred", "[Theoretical"} {
		if !strings.Contains(txt, lvl) {
			t.Fatalf("missing explicit evidence level %q in audit text:\n%s", lvl, txt)
		}
	}

	md := RenderAuditMarkdown(rep)
	if !strings.Contains(md, "Open with metadata exposure") {
		t.Fatalf("expected human-readable exposure posture in markdown:\n%s", md)
	}
}

