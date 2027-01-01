package tests

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/storage"
	"github.com/Jamels/netwatch/internal/transparency"
)

func buildTestBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "netwatch")
	cmd := exec.Command("go", "build", "-o", bin, "../cmd/netwatch")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("failed building netwatch binary: %v\n%s", err, out)
	}
	return bin
}

func runCLI(t *testing.T, bin string, env []string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	// Avoid loading or writing the developer's real macOS/XDG config.
	home := t.TempDir()
	cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, "config"), "XDG_DATA_HOME="+filepath.Join(home, "data"))
	cmd.Env = append(cmd.Env, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = 1
		}
	}
	return stdout.String(), stderr.String(), code
}

func TestCLIEndToEndDemoInspectExportCompareDeleteAndCompletions(t *testing.T) {
	bin := buildTestBinary(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "netwatch.db")
	env := []string{
		"XDG_CONFIG_HOME=" + filepath.Join(tmp, "cfg"),
		"XDG_DATA_HOME=" + filepath.Join(tmp, "data"),
	}

	// 1. Version & Help & Shell Completions
	out, _, code := runCLI(t, bin, env, "version", "--json")
	if code != 0 || !strings.Contains(out, `"app": "NetWatch"`) {
		t.Fatalf("version --json failed (code=%d): %s", code, out)
	}
	for _, shell := range []string{"bash", "zsh", "fish"} {
		compOut, _, cCode := runCLI(t, bin, env, "completion", shell)
		if cCode != 0 || !strings.Contains(compOut, "netwatch") {
			t.Fatalf("completion %s failed (code=%d)", shell, cCode)
		}
	}

	// 2. Non-TTY interactive root command must exit with code 2 cleanly (no escape sequences)
	_, errOut, code := runCLI(t, bin, env, "--db", dbPath)
	if code != 2 || strings.Contains(errOut, "\x1b") {
		t.Fatalf("expected exit 2 without ANSI escapes in non-TTY, got code=%d stderr=%q", code, errOut)
	}

	// 4. Demo headless recording #1
	_, demoErr, code := runCLI(t, bin, env, "demo", "--headless", "--duration", "4s", "--interval", "200ms", "--record", "--name", "demo-before", "--db", dbPath)
	if code != 0 {
		t.Fatalf("demo #1 failed (code=%d): %s", code, demoErr)
	}
	dbInfo, err := os.Stat(dbPath)
	if err != nil || dbInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on DB, got %v err=%v", dbInfo.Mode().Perm(), err)
	}

	// 5. Demo headless recording #2
	_, _, code = runCLI(t, bin, env, "demo", "--headless", "--duration", "3s", "--interval", "200ms", "--record", "--name", "demo-after", "--db", dbPath)
	if code != 0 {
		t.Fatalf("demo #2 failed (code=%d)", code)
	}

	// 6. Sessions list & Inspect latest + rename/remove marker
	sessOut, _, code := runCLI(t, bin, env, "sessions", "--json", "--db", dbPath)
	if code != 0 {
		t.Fatalf("sessions failed (code=%d)", code)
	}
	var sessList []network.Session
	if err := json.Unmarshal([]byte(sessOut), &sessList); err != nil || len(sessList) != 2 {
		t.Fatalf("expected 2 sessions, got %d err=%v", len(sessList), err)
	}

	inspOut, _, code := runCLI(t, bin, env, "inspect", "demo-before", "--json", "--db", dbPath)
	if code != 0 {
		t.Fatalf("inspect failed (code=%d)", code)
	}
	var insp struct {
		Markers []network.LocationMarker `json:"markers"`
		Summary struct {
			SampleCount int `json:"sample_count"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(inspOut), &insp); err != nil || insp.Summary.SampleCount < 10 || len(insp.Markers) == 0 {
		t.Fatalf("unexpected inspect output: err=%v samples=%d markers=%d", err, insp.Summary.SampleCount, len(insp.Markers))
	}

	// Rename first marker
	firstMarkerID := insp.Markers[0].ID
	_, _, code = runCLI(t, bin, env, "inspect", "demo-before", "--rename-marker", itoa64(firstMarkerID)+"=Studio", "--db", dbPath)
	if code != 0 {
		t.Fatalf("rename marker failed: code=%d", code)
	}

	// 7. Export formats & overwrite protection
	mdOutPath := filepath.Join(tmp, "out.md")
	_, _, code = runCLI(t, bin, env, "export", "demo-before", "--format", "markdown", "--output", mdOutPath, "--db", dbPath)
	if code != 0 {
		t.Fatalf("export markdown failed: code=%d", code)
	}
	// Overwrite without --force must exit with 5
	_, _, code = runCLI(t, bin, env, "export", "demo-before", "--format", "markdown", "--output", mdOutPath, "--db", dbPath)
	if code != 5 {
		t.Fatalf("expected exit code 5 for overwrite protection, got %d", code)
	}
	// Overwrite with --force succeeds
	_, _, code = runCLI(t, bin, env, "export", "demo-before", "--format", "markdown", "--output", mdOutPath, "--force", "--db", dbPath)
	if code != 0 {
		t.Fatalf("export --force failed: code=%d", code)
	}
	mdBytes, _ := os.ReadFile(mdOutPath)
	if !strings.Contains(string(mdBytes), "Studio") || !strings.Contains(string(mdBytes), "SYNTHETIC DEMO") {
		t.Fatalf("exported markdown missing renamed marker or demo banner")
	}

	// Bundle export -> all 6 files
	bundleDir := filepath.Join(tmp, "bundle-dir")
	_, _, code = runCLI(t, bin, env, "export", "demo-before", "--format", "bundle", "--output", bundleDir, "--db", dbPath)
	if code != 0 {
		t.Fatalf("export bundle failed: code=%d", code)
	}
	for _, fn := range []string{"report.md", "samples.csv", "events.json", "signal-history.svg", "latency-history.svg", "metadata.json"} {
		if _, err := os.Stat(filepath.Join(bundleDir, fn)); err != nil {
			t.Fatalf("missing bundle file %s: %v", fn, err)
		}
	}
	sigSVG, _ := os.ReadFile(filepath.Join(bundleDir, "signal-history.svg"))
	var v any
	if err := xml.Unmarshal(sigSVG, &v); err != nil {
		t.Fatalf("invalid bundle SVG XML: %v", err)
	}

	// 8. Compare
	cmpOut, _, code := runCLI(t, bin, env, "compare", "previous", "latest", "--format", "markdown", "--db", dbPath)
	if code != 0 || !strings.Contains(cmpOut, "Comparability Warnings") {
		t.Fatalf("compare failed (code=%d): %s", code, cmpOut)
	}

	// 9. Delete requires --yes non-interactively
	_, _, code = runCLI(t, bin, env, "delete", "latest", "--db", dbPath)
	if code == 0 {
		t.Fatal("expected delete without --yes to fail in non-TTY")
	}
	_, _, code = runCLI(t, bin, env, "delete", "latest", "--yes", "--db", dbPath)
	if code != 0 {
		t.Fatalf("delete --yes failed: code=%d", code)
	}
}

func TestHostDoctorAndInterfacesJSON(t *testing.T) {
	bin := buildTestBinary(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "netwatch.db")
	env := []string{"HOME=" + tmp, "XDG_CONFIG_HOME=" + filepath.Join(tmp, "cfg"), "XDG_DATA_HOME=" + filepath.Join(tmp, "data")}
	cfgPath := filepath.Join(tmp, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[probes]\ndisable_dns_probe = true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Ensure genuine host metadata is readable, without external DNS.
	docOut, _, code := runCLI(t, bin, env, "doctor", "--json", "--db", dbPath, "--config", cfgPath)
	if code != 0 || strings.Contains(docOut, "\x1b") {
		t.Fatalf("doctor --json failed (code=%d): %s", code, docOut)
	}
	var docMap map[string]any
	if err := json.Unmarshal([]byte(docOut), &docMap); err != nil {
		t.Fatalf("invalid doctor JSON: %v", err)
	}

	ifOut, _, code := runCLI(t, bin, env, "interfaces", "--json", "--db", dbPath, "--config", cfgPath)
	if code != 0 || strings.Contains(ifOut, "192.168.0.2") || strings.Contains(ifOut, "02:00:00:00:00:01") {
		t.Fatalf("interfaces leaked raw IP/MAC by default (code=%d): %s", code, ifOut)
	}
}

func TestLiveMonitorOnVMWithPrivacyDefault(t *testing.T) {
	target := os.Getenv("NETWATCH_SMOKE_TARGET")
	if os.Getenv("NETWATCH_LIVE_SMOKE") != "1" || target == "" {
		t.Skip("set NETWATCH_LIVE_SMOKE=1 and NETWATCH_SMOKE_TARGET on an authorised wired host")
	}
	bin := buildTestBinary(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "live.db")
	env := []string{
		"XDG_CONFIG_HOME=" + filepath.Join(tmp, "cfg"),
		"XDG_DATA_HOME=" + filepath.Join(tmp, "data"),
	}

	cfgPath := filepath.Join(tmp, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[probes]\ndisable_external_probe = true\ndisable_dns_probe = true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := runCLI(t, bin, env, "monitor", "--config", cfgPath, "--gateway", target, "--headless", "--duration", "3s", "--interval", "1s", "--name", "vm-live", "--json", "--db", dbPath)
	if code != 0 {
		t.Fatalf("live monitor failed (code=%d): stderr=%s\nstdout=%s", code, errOut, out)
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("headless JSON emitted ANSI escapes: %s", out)
	}
	// The authorised gateway must not appear in default output or exports.
	if strings.Contains(out, target) {
		t.Fatalf("raw IP leaked in default privacy mode: %s", out)
	}

	// Export CSV and verify genuine measured RTT and NO fabricated Wi-Fi RSSI on wired VM
	csvPath := filepath.Join(tmp, "live.csv")
	_, _, code = runCLI(t, bin, env, "export", "latest", "--format", "csv", "--output", csvPath, "--db", dbPath)
	if code != 0 {
		t.Fatalf("live CSV export failed (code=%d)", code)
	}
	csvRaw, _ := os.ReadFile(csvPath)
	if strings.Contains(string(csvRaw), target) {
		t.Fatalf("raw gateway IP leaked into CSV:\n%s", csvRaw)
	}
	recs, err := csv.NewReader(bytes.NewReader(csvRaw)).ReadAll()
	if err != nil || len(recs) < 3 {
		t.Fatalf("expected >= 2 data rows in live CSV, got %d err=%v", len(recs)-1, err)
	}
	// The wired smoke test must preserve RTT without inventing Wi-Fi measurements.
	hdr := recs[0]
	col := map[string]int{}
	for i, h := range hdr {
		col[h] = i
	}
	row := recs[1]
	if row[col["gw_ip"]] != "GW-01" {
		t.Fatalf("expected pseudonymized gw_ip GW-01, got %q", row[col["gw_ip"]])
	}
	if row[col["gw_status"]] != "ok" || row[col["gw_rtt_ms"]] == "" {
		t.Fatalf("expected genuine measured gateway RTT on VM, got status=%q rtt=%q", row[col["gw_status"]], row[col["gw_rtt_ms"]])
	}
	if row[col["rssi_status"]] == "ok" {
		t.Fatalf("wired VM interface must not fabricate RSSI=ok: %+v", row)
	}
}

func TestCrashRecoveryViaStore(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "crash.db")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Add(-1 * time.Minute)
	if err := st.CreateSession(network.Session{
		ID: "crash-01", Name: "crashed", Mode: network.ModeSurvey, Status: network.SessionRecording,
		OS: "linux", Arch: "amd64", AppVersion: "test", StartedAt: t0,
	}, network.SessionConfig{IntervalMs: 1000}, network.CapabilityReport{}); err != nil {
		t.Fatal(err)
	}
	_ = st.InsertSample("crash-01", network.Sample{
		Seq: 0, Timestamp: t0, ElapsedMs: 0, InterfaceName: "enp0s3", Connectivity: network.ConnOnline,
	})
	_ = st.Close()

	bin := buildTestBinary(t)
	out, _, code := runCLI(t, bin, nil, "inspect", "crash-01", "--json", "--db", dbPath)
	if code != 0 || !strings.Contains(out, `"status": "interrupted"`) {
		t.Fatalf("expected interrupted crash recovery, got code=%d out=%s", code, out)
	}
}

func itoa64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestDoctorOUIUPnPAndPrivacyFlags(t *testing.T) {
	bin := buildTestBinary(t)
	tmp := t.TempDir()
	env := []string{
		"XDG_CONFIG_HOME=" + filepath.Join(tmp, "cfg"),
		"XDG_DATA_HOME=" + filepath.Join(tmp, "data"),
	}

	cfgPath := filepath.Join(tmp, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[probes]\ndisable_dns_probe = true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := runCLI(t, bin, env, "doctor", "--json", "--config", cfgPath, "--db", filepath.Join(tmp, "test.db"))
	if code != 0 {
		t.Fatalf("doctor --json failed (code=%d): %s\n%s", code, errOut, out)
	}
	var doc struct {
		LivePrivacy        bool   `json:"live_privacy"`
		RawIdentifiers     bool   `json:"raw_identifiers"`
		UPnPEnabled        bool   `json:"upnp_enabled"`
		OUIDatabaseEntries int    `json:"oui_database_entries"`
		GatewayVendor      string `json:"gateway_vendor"`
		DefaultRoute       struct {
			Available  bool   `json:"available"`
			GatewayMAC string `json:"gateway_mac"`
		} `json:"default_route"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("decode doctor --json: %v\n%s", err, out)
	}
	if doc.OUIDatabaseEntries <= 30000 {
		t.Fatalf("expected > 30000 IEEE OUI entries, got %d", doc.OUIDatabaseEntries)
	}
	if doc.LivePrivacy || doc.RawIdentifiers || doc.UPnPEnabled {
		t.Fatalf("unexpected default flags in doctor: %+v", doc)
	}
	if doc.DefaultRoute.Available && doc.DefaultRoute.GatewayMAC != "" {
		if strings.Contains(doc.DefaultRoute.GatewayMAC, ":") || doc.DefaultRoute.GatewayMAC != "MAC-01" {
			t.Fatalf("expected pseudonymized MAC-01 in doctor --json, got %q", doc.DefaultRoute.GatewayMAC)
		}
	}

	out2, errOut2, code2 := runCLI(t, bin, env, "doctor", "--privacy", "--upnp", "--json", "--config", cfgPath, "--db", filepath.Join(tmp, "test.db"))
	if code2 != 0 {
		t.Fatalf("doctor --privacy --upnp --json failed: %s\n%s", errOut2, out2)
	}
	var doc2 struct {
		LivePrivacy bool `json:"live_privacy"`
		UPnPEnabled bool `json:"upnp_enabled"`
	}
	if err := json.Unmarshal([]byte(out2), &doc2); err != nil {
		t.Fatalf("decode doctor2: %v", err)
	}
	if !doc2.LivePrivacy || !doc2.UPnPEnabled {
		t.Fatalf("expected live_privacy=true and upnp_enabled=true, got %+v", doc2)
	}
}

func TestAliasCLIWorkflow(t *testing.T) {
	bin := buildTestBinary(t)
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	env := []string{
		"XDG_CONFIG_HOME=" + filepath.Join(tmp, "cfg"),
		"XDG_DATA_HOME=" + filepath.Join(tmp, "data"),
	}

	if out, errOut, code := runCLI(t, bin, env, "alias", "set-ap", "00:11:22:33:44:55", "Living Room AP", "--config", cfgPath); code != 0 {
		t.Fatalf("alias set-ap failed: code=%d %s %s", code, errOut, out)
	}
	if out, errOut, code := runCLI(t, bin, env, "alias", "set-router", "192.168.0.1", "Edge Router", "--config", cfgPath); code != 0 {
		t.Fatalf("alias set-router failed: code=%d %s %s", code, errOut, out)
	}
	out, errOut, code := runCLI(t, bin, env, "alias", "list", "--json", "--config", cfgPath)
	if code != 0 {
		t.Fatalf("alias list failed: code=%d %s %s", code, errOut, out)
	}
	var listed struct {
		AccessPoints map[string]string `json:"access_points"`
		Routers      map[string]string `json:"routers"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil {
		t.Fatalf("unmarshal alias list: %v\n%s", err, out)
	}
	if listed.AccessPoints["00:11:22:33:44:55"] != "Living Room AP" || listed.Routers["192.168.0.1"] != "Edge Router" {
		t.Fatalf("unexpected aliases listed: %+v", listed)
	}
	if out, errOut, code := runCLI(t, bin, env, "alias", "remove", "192.168.0.1", "--config", cfgPath); code != 0 {
		t.Fatalf("alias remove failed: code=%d %s %s", code, errOut, out)
	}
}

func TestDemoRecordingAndExportsRedactRawIdentifiers(t *testing.T) {
	bin := buildTestBinary(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "demo-priv.db")
	env := []string{
		"XDG_CONFIG_HOME=" + filepath.Join(tmp, "cfg"),
		"XDG_DATA_HOME=" + filepath.Join(tmp, "data"),
	}

	if out, errOut, code := runCLI(t, bin, env, "demo", "--headless", "--duration", "2s", "--interval", "200ms", "--record", "--name", "demo-redact", "--db", dbPath); code != 0 {
		t.Fatalf("demo record failed: code=%d %s %s", code, errOut, out)
	}
	mdPath := filepath.Join(tmp, "demo.md")
	csvPath := filepath.Join(tmp, "demo.csv")
	if _, errOut, code := runCLI(t, bin, env, "export", "latest", "--format", "markdown", "--output", mdPath, "--db", dbPath); code != 0 {
		t.Fatalf("export markdown failed: code=%d %s", code, errOut)
	}
	if _, errOut, code := runCLI(t, bin, env, "export", "latest", "--format", "csv", "--output", csvPath, "--db", dbPath); code != 0 {
		t.Fatalf("export csv failed: code=%d %s", code, errOut)
	}

	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db: %v", err)
	}
	mdBytes, _ := os.ReadFile(mdPath)
	csvBytes, _ := os.ReadFile(csvPath)

	rawSecrets := []string{"DemoBuilding-WiFi", "02:de:mo:ap:01:01", "02:de:mo:ap:02:02", "192.0.2.1", "02:de:mo:gw:00:01"}
	for _, secret := range rawSecrets {
		if bytes.Contains(dbBytes, []byte(secret)) {
			t.Fatalf("raw demo identifier %q leaked into SQLite DB bytes", secret)
		}
		if bytes.Contains(mdBytes, []byte(secret)) {
			t.Fatalf("raw demo identifier %q leaked into Markdown export", secret)
		}
		if bytes.Contains(csvBytes, []byte(secret)) {
			t.Fatalf("raw demo identifier %q leaked into CSV export", secret)
		}
	}
}

func TestPolicyAuditsStorageAndPoliciesCLI(t *testing.T) {
	bin := buildTestBinary(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "policy.db")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ListPolicyAudits(5); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Empty DB listing
	out, errOut, code := runCLI(t, bin, nil, "policies", "list", "--db", dbPath)
	if code != 0 {
		t.Fatalf("policies list failed (code=%d): %s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "No policy audits") {
		t.Fatalf("unexpected policies list output: %s", out)
	}

	// Seed two sanitized policy audits directly to test offline CLI diffing and listing
	st, err = storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Add(-10 * time.Minute).UTC()
	a1 := transparency.AuditReport{
		ID:            "audit-01",
		Timestamp:     t0,
		NetworkLabel:  "HomeCorp-Private",
		InterfaceName: "wlan0",
		GatewayIP:     "10.42.0.1",
		DNS: transparency.DNSAuditResult{
			DoT853Reachable: "reachable",
			DoH443Reachable: "reachable",
			FilteringStatus: "none_observed",
			Summary:         "Standard resolution observed",
			Level:           transparency.EvidenceObserved,
		},
		Protocols: []transparency.ProtocolProbeResult{
			{Name: "HTTPS", Target: "example.com", Port: 443, Transport: "tcp", Status: "reachable", Level: transparency.EvidenceObserved},
			{Name: "DNS-over-TLS", Target: "1.1.1.1", Port: 853, Transport: "tcp", Status: "reachable", Level: transparency.EvidenceObserved},
		},
		TLS: []transparency.TLSCertAuditResult{
			{Target: "example.com:443", Reachable: true, TLSVersion: "TLS 1.3", ChainVerified: true, Level: transparency.EvidenceObserved},
		},
		Proxy: transparency.ProxyAuditResult{
			Level:   transparency.EvidenceObserved,
			Summary: "No proxy indicators",
		},
		CaptivePortal: transparency.CaptivePortalResult{
			TargetURL:  "http://connectivitycheck.gstatic.com/generate_204",
			StatusCode: 204,
			Level:      transparency.EvidenceObserved,
		},
	}
	a1.PolicyFingerprint = transparency.ComputePolicyFingerprint(a1)

	a2 := transparency.AuditReport{
		ID:            "audit-02",
		Timestamp:     t0.Add(5 * time.Minute),
		NetworkLabel:  "GuestPortal-Secret",
		InterfaceName: "wlan0",
		GatewayIP:     "172.16.99.1",
		DNS: transparency.DNSAuditResult{
			DoT853Reachable: "blocked_or_timeout",
			DoH443Reachable: "reachable",
			FilteringStatus: "suspected",
			Summary:         "DoT port 853 timed out",
			Level:           transparency.EvidenceInferred,
		},
		Protocols: []transparency.ProtocolProbeResult{
			{Name: "HTTPS", Target: "example.com", Port: 443, Transport: "tcp", Status: "reachable", Level: transparency.EvidenceObserved},
			{Name: "DNS-over-TLS", Target: "1.1.1.1", Port: 853, Transport: "tcp", Status: "timeout", Level: transparency.EvidenceObserved},
		},
		TLS: []transparency.TLSCertAuditResult{
			{Target: "example.com:443", Reachable: true, TLSVersion: "TLS 1.3", ChainVerified: false, InterceptionSuspect: true, Level: transparency.EvidenceInferred},
		},
		Proxy: transparency.ProxyAuditResult{
			TransparentProxy: true,
			ObservedHeaders:  []string{"Via: 1.1 proxy-internal"},
			Level:            transparency.EvidenceObserved,
			Summary:          "Proxy header observed",
		},
		CaptivePortal: transparency.CaptivePortalResult{
			TargetURL:   "http://connectivitycheck.gstatic.com/generate_204",
			StatusCode:  302,
			RedirectURL: "http://portal.local/login",
			Detected:    true,
			Level:       transparency.EvidenceObserved,
		},
	}
	a2.PolicyFingerprint = transparency.ComputePolicyFingerprint(a2)

	pseudo := privacy.NewPseudonymizer(false)
	transparency.SanitizeAuditReport(&a1, pseudo)
	transparency.SanitizeAuditReport(&a2, pseudo)
	if err := st.InsertPolicyAudit(a1); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertPolicyAudit(a2); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Verify policies list --json returns 2 sanitized audits without leaking raw identifiers
	listOut, errOut, code := runCLI(t, bin, nil, "policies", "list", "--json", "--db", dbPath)
	if code != 0 {
		t.Fatalf("policies list --json failed (code=%d): %s\n%s", code, errOut, listOut)
	}
	var listed []transparency.AuditReport
	if err := json.Unmarshal([]byte(listOut), &listed); err != nil {
		t.Fatalf("unmarshal policies list --json: %v\n%s", err, listOut)
	}
	if len(listed) != 2 {
		t.Fatalf("expected 2 policy audits, got %d", len(listed))
	}
	for _, secret := range []string{"HomeCorp-Private", "GuestPortal-Secret", "10.42.0.1", "172.16.99.1"} {
		if strings.Contains(listOut, secret) {
			t.Fatalf("raw identifier %q leaked in policies list --json", secret)
		}
	}

	// Verify policies diff previous latest --format markdown
	diffMD, errOut, code := runCLI(t, bin, nil, "policies", "diff", "previous", "latest", "--format", "markdown", "--db", dbPath)
	if code != 0 {
		t.Fatalf("policies diff markdown failed (code=%d): %s\n%s", code, errOut, diffMD)
	}
	for _, want := range []string{"# NetWatch Network Policy Comparison", "DNS-over-TLS", "TLS", "Captive portal"} {
		if !strings.Contains(diffMD, want) {
			t.Fatalf("expected %q in policies diff markdown:\n%s", want, diffMD)
		}
	}
	for _, secret := range []string{"HomeCorp-Private", "GuestPortal-Secret", "10.42.0.1", "172.16.99.1"} {
		if strings.Contains(diffMD, secret) {
			t.Fatalf("raw identifier %q leaked in policies diff markdown", secret)
		}
	}

	// Verify policies diff previous latest --format json
	diffJSON, errOut, code := runCLI(t, bin, nil, "policies", "diff", "previous", "latest", "--format", "json", "--db", dbPath)
	if code != 0 {
		t.Fatalf("policies diff --format json failed (code=%d): %s\n%s", code, errOut, diffJSON)
	}
	var diffPayload map[string]any
	if err := json.Unmarshal([]byte(diffJSON), &diffPayload); err != nil {
		t.Fatalf("unmarshal policies diff --format json: %v\n%s", err, diffJSON)
	}
	if _, ok := diffPayload["diffs"]; !ok {
		t.Fatalf("expected diffs key in diff json: %s", diffJSON)
	}
}
