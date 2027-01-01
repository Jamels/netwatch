package tui

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Jamels/netwatch/internal/config"
	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/platform/stub"
	"github.com/Jamels/netwatch/internal/sampling"
	"github.com/Jamels/netwatch/internal/theme"
	"github.com/Jamels/netwatch/internal/transparency"
)

func buildTestSamples() ([]network.Sample, []network.Event) {
	t0 := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)
	samples := make([]network.Sample, 20)
	for i := range samples {
		ts := t0.Add(time.Duration(i) * time.Second)
		samples[i] = network.Sample{
			Seq:           int64(i),
			Timestamp:     ts,
			ElapsedMs:     int64(i) * 1000,
			MarkerLabel:   "Office",
			InterfaceName: "wlan0",
			Connectivity:  network.ConnOnline,
			Wireless: network.WirelessMetrics{
				Interface:       network.OKString("wlan0", "test", ts),
				Associated:      true,
				SSID:            network.OKString("NET-01", "test", ts),
				BSSID:           network.OKString("AP-01", "test", ts),
				BSSIDVendor:     network.OKString("Ubiquiti Inc", "oui-db", ts),
				Security:        network.OKString("WPA3 Personal", "nl80211", ts),
				RSSI:            network.OKInt(-48-(i%6), "dBm", "test", ts),
				NoiseFloor:      network.OKInt(-92, "dBm", "test", ts),
				SNR:             network.OKInt(44-(i%6), "dB", "test", ts),
				Channel:         network.OKInt(44, "", "test", ts),
				ChannelWidthMHz: network.OKInt(80, "MHz", "test", ts),
				Band:            network.OKString("5 GHz", "test", ts),
				Standard:        network.OKString("802.11ax (Wi-Fi 6)", "test", ts),
				TxRateMbps:      network.OKFloat(866.7, "Mbps", "test", ts),
			},
			Perf: network.PerfMetrics{
				ActiveInterface: network.OKString("wlan0", "test", ts),
				InterfaceType:   "wifi",
				GatewayIP:       network.OKString("GW-01", "test", ts),
				GatewayMAC:      network.OKString("MAC-01", "test", ts),
				RouterVendor:    network.OKString("ASUSTek", "upnp-igd", ts),
				RouterModel:     network.OKString("RT-AX88U", "upnp-igd", ts),
				TopologyNote:    "Separate AP & gateway MACs",
				GatewayRTT:      network.OKFloat(2.1+float64(i%3)*0.2, "ms", "test", ts),
				ExternalRTT:     network.OKFloat(12.0+float64(i%5)*1.4, "ms", "test", ts),
				DNSRTT:          network.OKFloat(14.5, "ms", "test", ts),
			},
		}
	}
	events := []network.Event{
		{ElapsedMs: 0, Severity: network.SeverityInit, Type: "recording_started", Message: "Recording started"},
		{ElapsedMs: 5000, Severity: network.SeverityRoam, Type: "ap_roam", Message: "Access point changed (AP-01 -> AP-02)"},
		{ElapsedMs: 12000, Severity: network.SeverityWarn, Type: "weak_signal_start", Message: "Weak signal detected"},
	}
	return samples, events
}

func assertBounds(t *testing.T, view string, width, height int, noColor bool) {
	t.Helper()
	if noColor && strings.Contains(view, "\x1b") {
		t.Fatalf("noColor view leaked ANSI escapes")
	}
	lines := strings.Split(view, "\n")
	if len(lines) > height {
		t.Fatalf("height overflow: got %d lines, limit %d", len(lines), height)
	}
	for idx, line := range lines {
		if w := lipgloss.Width(line); w > width {
			t.Fatalf("width overflow on line %d (%dx%d): width=%d > %d\nline=%q", idx, width, height, w, width, line)
		}
	}
}

func TestResponsiveDashboardAllSizesThemesAndAdversarialStrings(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "1")
	t.Setenv("COLORTERM", "truecolor")
	sizes := [][2]int{
		{50, 15},
		{80, 24},
		{100, 30},
		{120, 40},
		{160, 50},
	}

	samples, events := buildTestSamples()
	// Inject long Unicode and escaped-attempt strings
	samples[len(samples)-1].MarkerLabel = "VeryLong日本語LocationLabel_\x1b[31mRED\x1b[0m_Room42_ExtraWide"
	samples[len(samples)-1].Wireless.SSID.Value = "SSID_\x1b]0;evil\x07_SuperLongNetworkNameThatMustNeverBreakTableColumns12345"

	for _, thName := range theme.BuiltinNames() {
		for _, ascii := range []bool{false, true} {
			for _, noColor := range []bool{false, true} {
				th, err := theme.Resolve(thName, nil, noColor, ascii, &bytes.Buffer{})
				if err != nil {
					t.Fatal(err)
				}
				m := NewDashboardModel(DashboardOptions{
					Theme:       th,
					Mode:        network.ModeDemo,
					SessionID:   "nw-demo-01",
					SessionName: "demo-walk",
					IsDemo:      true,
					Recording:   true,
				})
				m.samples = samples
				m.events = events
				last := samples[len(samples)-1]
				m.current = &last
				m.markerLbl = last.MarkerLabel

				for _, sz := range sizes {
					m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
					view := m.View().Content
					if sz[0] < 72 || sz[1] < 20 {
						if !strings.Contains(view, "too small") {
							t.Fatalf("expected small terminal notice at %dx%d", sz[0], sz[1])
						}
					} else if !strings.Contains(view, "NetWatch") {
						t.Fatalf("expected NETWATCH header at %dx%d", sz[0], sz[1])
					}
					if strings.Contains(view, "evil") && strings.Contains(view, "\x1b]0;") {
						t.Fatalf("OSC injection survived into view")
					}
					if thName == "cyberpunk" && !noColor && sz[0] == 100 && !strings.Contains(view, "\x1b[") {
						t.Fatalf("expected styled ANSI sequences in cyberpunk color mode at %dx%d", sz[0], sz[1])
					}
					assertBounds(t, view, sz[0], sz[1], noColor)
				}
			}
		}
	}

	// Verify pure 7-bit ASCII when ascii=true, noColor=true, and ASCII sample data
	thASCII, err := theme.Resolve("cyberpunk", nil, true, true, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	cleanSamples, cleanEvents := buildTestSamples()
	mASCII := NewDashboardModel(DashboardOptions{
		Theme:       thASCII,
		Mode:        network.ModeSurvey,
		SessionID:   "nw-ascii",
		SessionName: "ascii-check",
	})
	mASCII.samples = cleanSamples
	mASCII.events = cleanEvents
	lastClean := cleanSamples[len(cleanSamples)-1]
	mASCII.current = &lastClean
	for _, sz := range [][2]int{{80, 24}, {100, 30}, {120, 40}} {
		mASCII.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		asciiView := mASCII.View().Content
		assertBounds(t, asciiView, sz[0], sz[1], true)
		for _, r := range asciiView {
			if r > 127 {
				t.Fatalf("non-ASCII rune %q (U+%04X) leaked at %dx%d in --ascii --no-color mode\nview:\n%s", r, r, sz[0], sz[1], asciiView)
			}
		}
	}
}

func TestLiveIdentityPrivacyToggleIdentityAndAliasModals(t *testing.T) {
	th, _ := theme.Resolve("cyberpunk", nil, true, true, &bytes.Buffer{})
	ts := time.Now()

	live := network.Sample{
		InterfaceName: "wlan0",
		Connectivity:  network.ConnOnline,
		Wireless: network.WirelessMetrics{
			Interface:       network.OKString("wlan0", "nl80211", ts),
			Associated:      true,
			SSID:            network.OKString("HomeStudioWiFi", "nl80211", ts),
			BSSID:           network.OKString("00:15:6d:11:22:33", "nl80211", ts),
			BSSIDVendor:     network.OKString("Ubiquiti Inc", "oui-db", ts),
			APAlias:         network.OKString("Hallway Ceiling AP", "manual", ts),
			Security:        network.OKString("WPA3 Personal", "nl80211", ts),
			RSSI:            network.OKInt(-49, "dBm", "nl80211", ts),
			Channel:         network.OKInt(44, "", "nl80211", ts),
			ChannelWidthMHz: network.OKInt(80, "MHz", "nl80211", ts),
			Band:            network.OKString("5 GHz", "nl80211", ts),
			Standard:        network.OKString("802.11ax (Wi-Fi 6)", "nl80211", ts),
			TxRateMbps:      network.OKFloat(1200, "Mbps", "nl80211", ts),
		},
		Perf: network.PerfMetrics{
			ActiveInterface: network.OKString("wlan0", "/proc/net/route", ts),
			InterfaceType:   "wifi",
			GatewayIP:       network.OKString("192.168.50.1", "/proc/net/route", ts),
			GatewayMAC:      network.OKString("00:03:93:aa:bb:cc", "/proc/net/arp", ts),
			RouterVendor:    network.OKString("ASUSTek", "upnp-igd", ts),
			RouterModel:     network.OKString("RT-AX88U", "upnp-igd", ts),
			RouterAlias:     network.OKString("Closet Router", "manual", ts),
			TopologyNote:    "Separate AP & gateway MACs (separate router/AP)",
		},
	}
	stored := live.Clone()
	stored.Wireless.SSID.Value = "NET-01"
	stored.Wireless.BSSID.Value = "AP-01"
	stored.Wireless.APAlias = network.MissingString("manual", network.StatusUnavailable, "redacted", ts)
	stored.Perf.GatewayIP.Value = "GW-01"
	stored.Perf.GatewayMAC.Value = "MAC-01"
	stored.Perf.RouterAlias = network.MissingString("manual", network.StatusUnavailable, "redacted", ts)

	savedKind, savedKey, savedVal := "", "", ""
	m := NewDashboardModel(DashboardOptions{
		Theme:      th,
		Mode:       network.ModeDashboard,
		InitWidth:  120,
		InitHeight: 40,
		Callbacks: RecorderCallbacks{
			SaveAlias: func(kind, key, alias string) error {
				savedKind, savedKey, savedVal = kind, key, alias
				return nil
			},
		},
	})
	m.currentLive = &live
	m.currentStored = &stored
	m.current = &live
	m.events = []network.Event{
		{
			ElapsedMs:   1000,
			Severity:    network.SeverityWarn,
			Type:        "network_change",
			Message:     "Wi-Fi network changed (NET-01 -> NET-02)",
			LiveMessage: "Wi-Fi network changed (Guest -> HomeStudioWiFi)",
		},
	}

	// Default live view shows actual identifiers, vendors, models, security, and aliases
	liveView := m.View().Content
	assertBounds(t, liveView, 120, 40, true)
	for _, want := range []string{"HomeStudioWiFi", "00:15:6d:11:22:33", "Ubiquiti Inc", "WPA3 Personal", "192.168.50.1", "ASUSTek RT-AX88U", "Hallway Ceiling AP"} {
		if !strings.Contains(liveView, want) {
			t.Fatalf("expected live view to contain %q\nview:\n%s", want, liveView)
		}
	}
	if strings.Contains(liveView, "[PRIVACY]") {
		t.Fatal("privacy badge should not be shown when privacy mode is off")
	}

	// Press 's' -> Screen-sharing Privacy Mode ON
	m.Update(tea.KeyPressMsg{Code: 's', Text: "s"})
	if !m.privacyMode {
		t.Fatal("expected privacyMode=true after pressing s")
	}
	privView := m.View().Content
	assertBounds(t, privView, 120, 40, true)
	if !strings.Contains(privView, "[PRIVACY]") {
		t.Fatal("expected [PRIVACY] badge when privacyMode=true")
	}
	for _, secret := range []string{"HomeStudioWiFi", "00:15:6d:11:22:33", "192.168.50.1", "00:03:93:aa:bb:cc", "Hallway Ceiling AP", "Closet Router"} {
		if strings.Contains(privView, secret) {
			t.Fatalf("privacy mode leaked raw identifier %q:\n%s", secret, privView)
		}
	}
	for _, pseudo := range []string{"NET-01", "AP-01", "GW-01", "MAC-01"} {
		if !strings.Contains(privView, pseudo) {
			t.Fatalf("expected privacy mode to show pseudonym %q", pseudo)
		}
	}

	// Pressing 'a' in privacy mode refuses editing raw aliases
	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	if m.modal == modalAlias {
		t.Fatal("alias modal must stay blocked while privacyMode is active")
	}

	// Toggle privacy back off, test 'i' identity modal & 'a' alias modal
	m.Update(tea.KeyPressMsg{Code: 's', Text: "s"})
	m.Update(tea.KeyPressMsg{Code: 'i', Text: "i"})
	if m.modal != modalIdentity {
		t.Fatal("expected modalIdentity open on 'i'")
	}
	idView := m.View().Content
	assertBounds(t, idView, 120, 40, true)
	if !strings.Contains(idView, "Network & Hardware Details") {
		t.Fatalf("missing identity modal header: %s", idView)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})

	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	if m.modal != modalAlias {
		t.Fatal("expected modalAlias open on 'a'")
	}
	for _, r := range "Kitchen Mesh" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	_, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("expected async SaveAlias cmd")
	}
	resMsg := cmd()
	m.Update(resMsg)
	if savedKind != "ap" || savedKey != "00:15:6d:11:22:33" || savedVal != "Kitchen Mesh" {
		t.Fatalf("unexpected SaveAlias args: kind=%q key=%q val=%q", savedKind, savedKey, savedVal)
	}
}

func TestEdgeTopologiesEthernetVPNPermissionDeniedUnknownRouter(t *testing.T) {
	th, _ := theme.Resolve("minimal", nil, false, false, &bytes.Buffer{})
	ts := time.Now()
	sizes := [][2]int{{80, 24}, {100, 30}, {120, 40}}

	scenarios := []struct {
		name   string
		sample network.Sample
		expect string
	}{
		{
			name: "EthernetOnlyUnknownRouter",
			sample: network.Sample{
				InterfaceName: "enp0s3",
				Connectivity:  network.ConnOnline,
				Wireless: network.WirelessMetrics{
					Interface:   network.OKString("enp0s3", "interface-type", ts),
					Associated:  false,
					SSID:        network.MissingString("interface-type", network.StatusUnsupported, "ethernet", ts),
					BSSID:       network.MissingString("interface-type", network.StatusUnsupported, "ethernet", ts),
					BSSIDVendor: network.MissingString("oui-db", network.StatusUnsupported, "ethernet", ts),
					RSSI:        network.MissingInt("dBm", "interface-type", network.StatusUnsupported, "ethernet", ts),
				},
				Perf: network.PerfMetrics{
					ActiveInterface: network.OKString("enp0s3", "/proc/net/route", ts),
					InterfaceType:   "ethernet",
					GatewayIP:       network.OKString("192.168.0.1", "/proc/net/route", ts),
					GatewayMAC:      network.OKString("5a:c3:3c:28:67:08", "/proc/net/arp", ts),
					RouterVendor:    network.MissingString("oui-db", network.StatusUnavailable, "locally administered MAC", ts),
					RouterModel:     network.MissingString("upnp-igd", network.StatusUnavailable, "UPnP disabled", ts),
					TopologyNote:    "Wired Ethernet (enp0s3) - no wireless AP",
				},
			},
			expect: "Unknown",
		},
		{
			name: "VPNOverWiFi",
			sample: network.Sample{
				InterfaceName: "utun4",
				Connectivity:  network.ConnOnline,
				Wireless: network.WirelessMetrics{
					Interface:  network.OKString("en0", "corewlan", ts),
					Associated: true,
					SSID:       network.MissingString("corewlan", network.StatusPermissionDenied, "Location Services denied", ts),
					BSSID:      network.MissingString("corewlan", network.StatusPermissionDenied, "Location Services denied", ts),
					Security:   network.OKString("WPA2 Personal", "corewlan", ts),
					RSSI:       network.OKInt(-55, "dBm", "corewlan", ts),
				},
				Perf: network.PerfMetrics{
					ActiveInterface: network.OKString("utun4", "bsd-routing-socket", ts),
					InterfaceType:   "vpn",
					IsVPN:           true,
					GatewayIP:       network.OKString("10.8.0.1", "bsd-routing-socket", ts),
					GatewayMAC:      network.MissingString("route", network.StatusUnsupported, "VPN tunnel", ts),
					TopologyNote:    "VPN tunnel (utun4) over Wi-Fi (en0) - gateway is VPN, AP is local Wi-Fi",
				},
			},
			expect: "Restricted",
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			m := NewDashboardModel(DashboardOptions{Theme: th, Mode: network.ModeMonitor})
			cp := sc.sample
			m.currentLive = &cp
			m.current = &cp
			m.samples = []network.Sample{cp}
			for _, sz := range sizes {
				m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
				out := m.View().Content
				assertBounds(t, out, sz[0], sz[1], false)
				if !strings.Contains(out, sc.expect) {
					t.Fatalf("%s (%dx%d): expected %q in view:\n%s", sc.name, sz[0], sz[1], sc.expect, out)
				}
			}
		})
	}
}

func TestDashboardInteractionsAndBackgroundSampling(t *testing.T) {
	th, _ := theme.Resolve("cyberpunk", nil, true, true, &bytes.Buffer{})
	cfg := config.Default()
	cfg.Probes.DisableDNSProbe = true
	sp := stub.New()
	eng := sampling.NewEngine(sampling.EngineOptions{
		SessionID:      "live-test",
		Config:         cfg,
		Provider:       sp,
		OnMarkLocation: func(label string, at time.Time, elapsedMs int64) (int64, int, error) { return 3, 1, nil },
	})

	recStarted := false
	recStopped := false
	m := NewDashboardModel(DashboardOptions{
		Engine:    eng,
		Theme:     th,
		Mode:      network.ModeDashboard,
		SessionID: "live",
		Callbacks: RecorderCallbacks{
			StartRecording: func(name string) (string, sampling.SampleHandler, sampling.EventHandler, sampling.MarkerOpener, error) {
				recStarted = true
				return "rec-123", nil, nil, nil, nil
			},
			StopRecording: func(sessionID string, missed int64, dur time.Duration) error {
				recStopped = true
				return nil
			},
		},
		InitWidth:  100,
		InitHeight: 30,
	})

	// Open Mark Location modal, type Kitchen, confirm
	m.Update(tea.KeyPressMsg{Code: 'm', Text: "m"})
	if m.modal != modalLocation {
		t.Fatal("expected location modal open")
	}
	for _, r := range "Kitchen" {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.modal != modalNone || m.markerLbl != "Kitchen" {
		t.Fatalf("expected Kitchen marked and modal closed, got modal=%v label=%q", m.modal, m.markerLbl)
	}

	// Help modal open & Esc dismiss
	m.Update(tea.KeyPressMsg{Code: '?', Text: "?"})
	if m.modal != modalHelp {
		t.Fatal("expected help modal open")
	}
	assertBounds(t, m.View().Content, 100, 30, true)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.modal != modalNone {
		t.Fatal("expected help modal dismissed on Esc")
	}

	// Pause, Record toggle, Quit
	m.Update(tea.KeyPressMsg{Code: 'p', Text: "p"})
	if !m.paused {
		t.Fatal("expected paused after p")
	}
	m.Update(tea.KeyPressMsg{Code: 'r', Text: "r"})
	if !recStarted || !m.recording {
		t.Fatal("expected recording started on r")
	}
	_, cmd := m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	if !recStopped || cmd == nil {
		t.Fatal("expected recording stopped cleanly and Quit returned on q")
	}
	_ = context.Background()
}

func TestReplayModelControlsAndBounds(t *testing.T) {
	th, _ := theme.Resolve("cyberpunk", nil, false, false, &bytes.Buffer{})
	samples, events := buildTestSamples()
	samples[10].MarkerLabel = "Kitchen"
	data := network.SessionData{
		Session: network.Session{ID: "nw-rep-1", Name: "replay-demo", Mode: network.ModeSurvey, Status: network.SessionCompleted, DurationMs: 20000},
		Config:  network.SessionConfig{IntervalMs: 1000},
		Markers: []network.LocationMarker{{ID: 1, Label: "Office", VisitIndex: 1}, {ID: 2, Label: "Kitchen", VisitIndex: 1}},
		Samples: samples,
		Events:  events,
	}

	rm := NewReplayModel(data, th, 2.0, "")
	rm.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	assertBounds(t, rm.View().Content, 120, 40, false)

	// Step right, jump event, speed up, filter location
	rm.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	if rm.cursor != 1 {
		t.Fatalf("expected cursor 1, got %d", rm.cursor)
	}
	rm.Update(tea.KeyPressMsg{Code: ']', Text: "]"})
	if rm.cursor == 1 {
		t.Fatal("expected ] to advance to next event")
	}
	rm.Update(tea.KeyPressMsg{Code: 'f', Text: "f"})
	if rm.locFiltIdx != 1 {
		t.Fatalf("expected location filter cycled to 1, got %d", rm.locFiltIdx)
	}
	assertBounds(t, rm.View().Content, 120, 40, false)
}

func TestMainMenuGuidedNumberedNavigationAndToggles(t *testing.T) {
	th, _ := theme.Resolve("cyberpunk", nil, false, false, &bytes.Buffer{})
	menu := NewMenuModel(MenuOptions{
		Theme:   th,
		Version: "v0.1.0",
		LoadPreview: func(context.Context) MenuPreview {
			return MenuPreview{
				Ready:        true,
				Interface:    "en0",
				SSID:         "CorpWiFi",
				Security:     "WPA3 Personal",
				GatewayIP:    "192.0.2.1",
				RouterVendor: "ASUSTek",
				Connectivity: network.ConnOnline,
				SessionCount: 3,
				AliasCount:   2,
			}
		},
	})
	menu.Update(menuPreviewMsg(menu.loadPreview(context.Background())))

	for _, sz := range [][2]int{{80, 24}, {100, 30}, {120, 40}} {
		menu.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		view := menu.View().Content
		assertBounds(t, view, sz[0], sz[1], false)
		for _, want := range []string{"START HERE", "1", "Network Check", "5", "System Check", "6", "Endpoint Diagnostics", "CorpWiFi"} {
			if !strings.Contains(view, want) {
				t.Fatalf("menu %dx%d missing %q", sz[0], sz[1], want)
			}
		}
	}

	// Toggle privacy mode masks live preview SSID and GatewayIP
	menu.Update(tea.KeyPressMsg{Code: 's', Text: "s"})
	if !menu.PrivacyMode() {
		t.Fatal("expected PrivacyMode=true after s")
	}
	privView := menu.View().Content
	if strings.Contains(privView, "CorpWiFi") || strings.Contains(privView, "192.0.2.1") {
		t.Fatalf("privacy mode leaked raw preview identifiers:\n%s", privView)
	}
	if !strings.Contains(privView, "[PRIVACY]") {
		t.Fatalf("expected [PRIVACY] badge in menu")
	}

	// Toggle UPnP
	menu.Update(tea.KeyPressMsg{Code: 'u', Text: "u"})
	if !menu.UPnPEnabled() {
		t.Fatal("expected UPnPEnabled=true after u")
	}

	// Secondary shortcut 'a' launches Device Names, 'd' launches Demo, and '1' launches Network Check
	_, cmd := menu.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	if cmd == nil || menu.Result() != MenuActionAliases {
		t.Fatalf("expected MenuActionAliases on 'a', got %v", menu.Result())
	}
	_, cmd = menu.Update(tea.KeyPressMsg{Code: 'd', Text: "d"})
	if cmd == nil || menu.Result() != MenuActionDemo {
		t.Fatalf("expected MenuActionDemo on 'd', got %v", menu.Result())
	}
	_, cmd = menu.Update(tea.KeyPressMsg{Code: '1', Text: "1"})
	if cmd == nil || menu.Result() != MenuActionTransparency {
		t.Fatalf("expected MenuActionTransparency on '1', got %v", menu.Result())
	}
	_, cmd = menu.Update(tea.KeyPressMsg{Code: '6', Text: "6"})
	if cmd == nil || menu.Result() != MenuActionDiagnose {
		t.Fatal("expected Diagnose shortcut on 6")
	}
}

func TestAliasManagerInteractiveCRUDAndDashboardSavedTab(t *testing.T) {
	th, _ := theme.Resolve("minimal", nil, false, false, &bytes.Buffer{})
	cfg := config.AliasesConfig{
		AccessPoints: map[string]string{"02:00:00:00:00:01": "Old AP"},
		Routers:      map[string]string{"192.0.2.1": "Main GW"},
	}
	var savedKind, savedKey, savedVal, deletedKey string
	am := NewAliasManagerModel(AliasManagerOptions{
		Theme:          th,
		Aliases:        cfg,
		DetectedAP:     "02:00:00:00:00:02",
		DetectedRouter: "192.0.2.1",
		SaveAlias: func(kind, key, alias string) error {
			savedKind, savedKey, savedVal = kind, key, alias
			return nil
		},
		DeleteAlias: func(key string) error {
			deletedKey = key
			return nil
		},
	})
	am.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	v := am.View().Content
	assertBounds(t, v, 100, 30, false)
	if !strings.Contains(v, "Old AP") || !strings.Contains(v, "Main GW") {
		t.Fatalf("expected existing aliases in AliasManager view:\n%s", v)
	}

	// Quick-alias detected AP via 'a'
	am.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	for _, r := range "Studio AP" {
		am.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	am.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if savedKind != "ap" || savedKey != "02:00:00:00:00:02" || savedVal != "Studio AP" {
		t.Fatalf("unexpected quick-alias save: kind=%s key=%s val=%s", savedKind, savedKey, savedVal)
	}

	// Delete first row via 'd'
	am.Update(tea.KeyPressMsg{Code: 'd', Text: "d"})
	if deletedKey == "" {
		t.Fatal("expected DeleteAlias callback invoked on 'd'")
	}

	// Verify dashboard modalAlias Saved Aliases tab
	dm := NewDashboardModel(DashboardOptions{
		Theme: th,
		Mode:  network.ModeSurvey,
		Callbacks: RecorderCallbacks{
			ListAliases: func() config.AliasesConfig { return cfg },
			DeleteAlias: func(key string) error { deletedKey = "dash:" + key; return nil },
		},
	})
	dm.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	dm.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	if dm.modal != modalAlias || dm.aliasKindIdx != 2 {
		t.Fatalf("expected modalAlias tab 2 when no live device detected, got modal=%v tab=%d", dm.modal, dm.aliasKindIdx)
	}
	dmView := dm.View().Content
	assertBounds(t, dmView, 100, 30, false)
	if !strings.Contains(dmView, "Old AP") {
		t.Fatalf("expected Saved Aliases tab to list Old AP:\n%s", dmView)
	}
	_, cmd := dm.Update(tea.KeyPressMsg{Code: 'd', Text: "d"})
	if cmd == nil {
		t.Fatal("expected delete command from Saved Aliases tab")
	}
	msg := cmd()
	dm.Update(msg)
	if !strings.HasPrefix(deletedKey, "dash:") {
		t.Fatalf("expected dashboard delete callback, got %q", deletedKey)
	}
}

func TestSessionsBrowserAndDoctorViewModels(t *testing.T) {
	th, _ := theme.Resolve("cyberpunk", nil, true, true, &bytes.Buffer{})
	sb := NewSessionsBrowserModel([]network.Session{
		{ID: "nw-1", Name: "office-walk", Mode: network.ModeSurvey, Status: network.SessionCompleted, SampleCount: 42, DurationMs: 42000},
	}, th, 90, 26)
	v := sb.View().Content
	assertBounds(t, v, 90, 26, true)
	if !strings.Contains(v, "office-walk") {
		t.Fatalf("expected session in browser view:\n%s", v)
	}
	_, cmd := sb.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil || sb.SelectedSessionID() != "nw-1" {
		t.Fatalf("expected nw-1 selected, got %q", sb.SelectedSessionID())
	}

	dv := NewDoctorViewModel(func(context.Context) (string, error) {
		return "NetWatch Doctor OK\nOUI Database: 40633", nil
	}, th, 90, 26)
	dv.Update(dv.Init()())
	dvView := dv.View().Content
	assertBounds(t, dvView, 90, 26, true)
	if !strings.Contains(dvView, "40633") {
		t.Fatalf("expected doctor output in DoctorViewModel:\n%s", dvView)
	}
}

func TestDistributionAndSurveySummaryModal(t *testing.T) {
	th, _ := theme.Resolve("cyberpunk", nil, false, false, &bytes.Buffer{})
	samples, events := buildTestSamples()
	data := network.SessionData{
		Session: network.Session{ID: "nw-dist", Name: "dist-test", Mode: network.ModeSurvey, Status: network.SessionCompleted},
		Markers: []network.LocationMarker{{ID: 1, Label: "Office", VisitIndex: 1}},
		Samples: samples,
		Events:  events,
	}
	rm := NewReplayModel(data, th, 1.0, "")
	rm.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	rm.Update(tea.KeyPressMsg{Code: 'd', Text: "d"})
	if rm.modal != modalDistribution {
		t.Fatalf("expected modalDistribution on 'd', got %v", rm.modal)
	}
	view := rm.View().Content
	assertBounds(t, view, 100, 30, false)
	for _, want := range []string{"SIGNAL QUALITY", "LOCATIONS", "CORRELATIONS", "Office"} {
		if !strings.Contains(view, want) {
			t.Fatalf("expected %q in distribution modal:\n%s", want, view)
		}
	}
	rm.Update(tea.KeyPressMsg{Code: 'd', Text: "d"})
	if rm.modal != modalNone {
		t.Fatalf("expected modal closed on second 'd', got %v", rm.modal)
	}
}

func TestTransparencyAndPoliciesModels(t *testing.T) {
	th, _ := theme.Resolve("cyberpunk", nil, false, false, &bytes.Buffer{})
	liveRep := transparency.AuditReport{
		ID:                "pa-live",
		NetworkLabel:      "CafeGuest",
		InterfaceName:     "en0",
		GatewayIP:         "192.0.2.1",
		PolicyFingerprint: "abcd1234",
		DNS:               transparency.DNSAuditResult{FilteringStatus: "suspected", Level: transparency.EvidenceInferred, DoT853Reachable: "timeout", DoH443Reachable: "reachable", Summary: "Sinkhole suspected"},
		Protocols:         []transparency.ProtocolProbeResult{{Name: "HTTPS", Target: "example.com", Port: 443, Status: "reachable", LatencyMs: 12.1, Level: transparency.EvidenceObserved}},
		TLS:               []transparency.TLSCertAuditResult{{Target: "example.com:443", ChainVerified: true, Level: transparency.EvidenceObserved, Summary: "Verified TLS 1.3"}},
		Findings: []transparency.Finding{
			{Category: "dns", Level: transparency.EvidenceInferred, Title: "DNS Filtering", Detail: "Sinkhole suspected"},
			{Category: "visibility", Level: transparency.EvidenceTheoretical, Title: "Operator Visibility", Detail: "Metadata visible; does not prove logging"},
		},
	}
	storedRep := liveRep
	storedRep.NetworkLabel = "NET-01"
	storedRep.GatewayIP = "GW-01"

	tm := NewTransparencyModel(TransparencyOptions{
		Theme: th,
		RunAudit: func(context.Context) (transparency.AuditReport, transparency.AuditReport, []string, error) {
			return liveRep, storedRep, []string{"DNS filtering changed: none_observed -> suspected"}, nil
		},
		InitWidth:  110,
		InitHeight: 32,
	})
	tm.Update(tm.Init()())
	v := tm.View().Content
	assertBounds(t, v, 110, 32, false)
	for _, want := range []string{"Network Check", "CafeGuest", "Inferred", "Theoretical", "CHANGES SINCE PREVIOUS CHECK"} {
		if !strings.Contains(v, want) {
			t.Fatalf("expected %q in TransparencyModel view:\n%s", want, v)
		}
	}
	// Privacy toggle masks CafeGuest -> NET-01
	tm.Update(tea.KeyPressMsg{Code: 's', Text: "s"})
	pv := tm.View().Content
	if strings.Contains(pv, "CafeGuest") || !strings.Contains(pv, "NET-01") {
		t.Fatalf("expected privacy mode to mask CafeGuest in TransparencyModel:\n%s", pv)
	}
	// Cycle tabs 2, 3, 4
	for _, k := range []string{"2", "3", "4"} {
		tm.Update(tea.KeyPressMsg{Code: rune(k[0]), Text: k})
		assertBounds(t, tm.View().Content, 110, 32, false)
	}

	// PoliciesModel
	a2 := storedRep
	a2.ID = "pa-prev"
	a2.PolicyFingerprint = "11112222"
	a2.DNS.FilteringStatus = "none_observed"
	pm := NewPoliciesModel([]transparency.AuditReport{storedRep, a2}, th, 110, 32)
	pm.Update(tea.KeyPressMsg{Code: 'c', Text: "c"})
	pmView := pm.View().Content
	assertBounds(t, pmView, 110, 32, false)
	if !strings.Contains(pmView, "COMPARISON (") || !strings.Contains(pmView, "DNS filtering changed") {
		t.Fatalf("expected comparative policy diff in PoliciesModel:\n%s", pmView)
	}
}
