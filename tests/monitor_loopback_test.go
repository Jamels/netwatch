package tests

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/config"
	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/platform"
	"github.com/Jamels/netwatch/internal/platform/stub"
	"github.com/Jamels/netwatch/internal/probes"
	"github.com/Jamels/netwatch/internal/sampling"
	"github.com/Jamels/netwatch/internal/storage"
)

func TestMonitorLoopbackRecordingAndPrivacy(t *testing.T) {
	const gateway = "127.0.0.1"
	const gatewayMAC = "02:42:ac:11:00:25"
	ln, err := net.Listen("tcp", gateway+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	prober := probes.NewLatencyProber("tcp", time.Second, ln.Addr().(*net.TCPAddr).Port)
	defer prober.Close()

	now := time.Now()
	clock := sampling.NewFakeClock(now)
	provider := stub.New()
	provider.Route = platform.RouteInfo{Interface: "fixture-eth", InterfaceType: platform.TypeEthernet, Gateway: gateway, GatewayMAC: gatewayMAC, GatewayMACSource: "fixture", Family: "ipv4", Source: "fixture", Available: true}
	provider.Wireless = network.WirelessMetrics{RSSI: network.MissingInt("dBm", "fixture", network.StatusUnsupported, "wired interface", now)}
	cfg := config.Default()
	cfg.Probes.DisableExternalProbe = true
	cfg.Probes.DisableDNSProbe = true
	cfg.Probes.PublicIPEnabled = false
	cfg.Probes.NearbyScanEnabled = false
	cfg.Probes.UPnPDiscoveryEnabled = false

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "fixture.sqlite")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id := "fixture-monitor"
	if err := st.CreateSession(network.Session{ID: id, Name: id, Mode: network.ModeDashboard, Status: network.SessionRecording, StartedAt: now},
		network.SessionConfig{IntervalMs: 1000}, network.CapabilityReport{}); err != nil {
		t.Fatal(err)
	}
	writes := make(chan error, 2)
	engine := sampling.NewEngine(sampling.EngineOptions{SessionID: id, Config: cfg, Provider: provider, Prober: prober, Clock: clock, Recording: true,
		OnSample: func(sample network.Sample) { writes <- st.InsertSample(id, sample) }})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engine.Run(ctx) }()
	defer func() { cancel(); <-done }()
	for i := range 2 {
		select {
		case sample := <-engine.Samples():
			if err := <-writes; err != nil {
				t.Fatal(err)
			}
			if sample.Perf.GatewayIP.Value != "GW-01" || sample.Perf.GatewayMAC.Value != "MAC-01" || sample.Perf.GatewayRTT.Status != network.StatusOK || sample.Perf.GatewayRTT.Source != "tcp-connect" || sample.Perf.GatewayRTT.Value < 0 || sample.Wireless.RSSI.Status != network.StatusUnsupported {
				t.Fatalf("unexpected stored sample %d: %+v", i, sample)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out receiving loopback sample")
		}
		if i == 0 {
			clock.Advance(time.Second)
		}
	}
	if err := st.FinishSession(id, network.SessionCompleted, now.Add(time.Second), 1000, 0); err != nil {
		t.Fatal(err)
	}
	bin := buildTestBinary(t)
	env := []string{"HOME=" + tmp, "XDG_CONFIG_HOME=" + filepath.Join(tmp, "cfg"), "XDG_DATA_HOME=" + filepath.Join(tmp, "data")}
	out, errOut, code := runCLI(t, bin, env, "inspect", id, "--json", "--db", dbPath)
	if code != 0 || strings.Contains(out, "\x1b") || !json.Valid([]byte(out)) {
		t.Fatalf("inspect failed: %d %s", code, errOut)
	}
	csvPath := filepath.Join(tmp, "sample.csv")
	_, errOut, code = runCLI(t, bin, env, "export", id, "--format", "csv", "--output", csvPath, "--db", dbPath)
	if code != 0 {
		t.Fatalf("export CSV failed: %s", errOut)
	}
	csvRaw, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{gateway, gatewayMAC} {
		if strings.Contains(out, raw) || strings.Contains(string(csvRaw), raw) {
			t.Fatalf("raw fixture identifier leaked: %s", raw)
		}
	}
	rows, err := csv.NewReader(bytes.NewReader(csvRaw)).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("expected two recorded sample rows, got %d: %v", len(rows)-1, err)
	}
	cols := map[string]int{}
	for i, h := range rows[0] {
		cols[h] = i
	}
	for _, row := range rows[1:] {
		rtt, err := strconv.ParseFloat(row[cols["gw_rtt_ms"]], 64)
		if err != nil || rtt < 0 || row[cols["gw_ip"]] != "GW-01" || row[cols["gw_mac"]] != "MAC-01" || row[cols["gw_status"]] != "ok" || row[cols["gw_source"]] != "tcp-connect" || row[cols["rssi_status"]] != "unsupported" || row[cols["rssi_dbm"]] != "" {
			t.Fatalf("unexpected exported loopback sample: %v", row)
		}
	}
}
