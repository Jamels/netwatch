package tui

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/theme"
	"github.com/Jamels/netwatch/internal/transparency"
)

func TestReplayFooterShowsReplayControls(t *testing.T) {
	th, err := theme.Resolve("minimal", nil, false, false, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	data := network.SessionData{
		Session: network.Session{
			ID:            "sess-replay-footer",
			Name:          "Living Room Check",
			Mode:          network.ModeSurvey,
			InterfaceName: "wlan0",
			StartedAt:     ts,
		},
		Samples: []network.Sample{
			{
				Seq: 0, Timestamp: ts, ElapsedMs: 0, MarkerID: 1, MarkerLabel: "Office",
				InterfaceName: "wlan0", Connectivity: network.ConnOnline,
				Wireless: network.WirelessMetrics{Associated: true, SSID: network.OKString("HomeWiFi", "nl80211", ts), RSSI: network.OKInt(-49, "dBm", "nl80211", ts)},
				Perf:     network.PerfMetrics{ActiveInterface: network.OKString("wlan0", "route", ts), GatewayIP: network.OKString("192.168.1.1", "route", ts), GatewayRTT: network.OKFloat(2.1, "ms", "icmp", ts), ExternalRTT: network.OKFloat(12.3, "ms", "icmp", ts)},
			},
			{
				Seq: 1, Timestamp: ts.Add(time.Second), ElapsedMs: 1000, MarkerID: 1, MarkerLabel: "Office",
				InterfaceName: "wlan0", Connectivity: network.ConnOnline,
				Wireless: network.WirelessMetrics{Associated: true, SSID: network.OKString("HomeWiFi", "nl80211", ts), RSSI: network.OKInt(-51, "dBm", "nl80211", ts)},
				Perf:     network.PerfMetrics{ActiveInterface: network.OKString("wlan0", "route", ts), GatewayIP: network.OKString("192.168.1.1", "route", ts), GatewayRTT: network.OKFloat(2.4, "ms", "icmp", ts), ExternalRTT: network.OKFloat(13.0, "ms", "icmp", ts)},
			},
		},
	}

	rm := NewReplayModel(data, th, 1.0, "")
	rm.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	view := rm.View().Content
	assertBounds(t, view, 120, 36, false)

	for _, want := range []string{"Space", "Play/Pause", "Step", "Speed", "Esc"} {
		if !strings.Contains(view, want) {
			t.Fatalf("expected replay control %q in view:\n%s", want, view)
		}
	}
	for _, liveOnly := range []string{"R Rec", "M Mark"} {
		if strings.Contains(view, liveOnly) {
			t.Fatalf("replay view should not show live-only control %q:\n%s", liveOnly, view)
		}
	}
}

func TestTransparencyWrapsLongTextWithoutMidWordClip(t *testing.T) {
	th, err := theme.Resolve("minimal", nil, true, true, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	longDetail := "Local DHCP resolver forwarded queries across an upstream-forwarding-resolver boundary while server names remained cryptographically distinguishable."
	tm := NewTransparencyModel(TransparencyOptions{
		Theme:      th,
		InitWidth:  90,
		InitHeight: 30,
		RunAudit: func(_ context.Context) (transparency.AuditReport, transparency.AuditReport, []string, error) {
			rep := transparency.AuditReport{
				ID:                "aud-wrap-1",
				Timestamp:         time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC),
				NetworkLabel:      "CoffeeHouse",
				InterfaceName:     "wlan0",
				PolicyFingerprint: "wrap1234",
				Findings: []transparency.Finding{
					{
						Level:  transparency.EvidenceInferred,
						Title:  "Resolver boundary",
						Detail: longDetail,
					},
				},
			}
			return rep, rep, nil, nil
		},
	})
	tm.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
	if initCmd := tm.Init(); initCmd != nil {
		tm.Update(initCmd())
	}
	view := tm.View().Content
	assertBounds(t, view, 90, 30, true)

	for _, wholeWord := range []string{"upstream-forwarding-resolver", "cryptographically", "distinguishable."} {
		if !strings.Contains(view, wholeWord) {
			t.Fatalf("expected word %q to wrap cleanly without mid-word clipping in:\n%s", wholeWord, view)
		}
	}
}

func TestEscReturnsFromDashboardAndReplay(t *testing.T) {
	th, err := theme.Resolve("minimal", nil, false, false, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}

	dm := NewDashboardModel(DashboardOptions{Theme: th, Mode: network.ModeMonitor})
	dm.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	_, cmd := dm.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if cmd == nil {
		t.Fatal("expected quit command on Esc from DashboardModel")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg from DashboardModel Esc, got %T", cmd())
	}

	ts := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	rm := NewReplayModel(network.SessionData{
		Session: network.Session{ID: "s1", Name: "Test", Mode: network.ModeMonitor, StartedAt: ts},
	}, th, 1.0, "")
	rm.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	_, cmd = rm.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if cmd == nil {
		t.Fatal("expected quit command on Esc from ReplayModel")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg from ReplayModel Esc, got %T", cmd())
	}
}

func TestDashboardDeduplicatesInitialEvents(t *testing.T) {
	th, err := theme.Resolve("minimal", nil, false, false, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	dm := NewDashboardModel(DashboardOptions{Theme: th, Mode: network.ModeSurvey})
	ev := network.Event{
		ElapsedMs:   0,
		Severity:    network.SeverityInit,
		Type:        "location_mark",
		Message:     "Location marked: Office",
		LiveMessage: "Location marked: Office",
		MarkerLabel: "Office",
	}
	dm.ApplyEvent(ev)
	dm.ApplyEvent(ev)
	if len(dm.events) != 1 {
		t.Fatalf("expected duplicate initial event to be suppressed, got %d events", len(dm.events))
	}
}
