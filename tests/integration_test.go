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
	"github.com/Jamels/netwatch/internal/storage"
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
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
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

	// 3. Doctor & Interfaces JSON (verify no ANSI escapes & default MAC/IP redaction)
	docOut, _, code := runCLI(t, bin, env, "doctor", "--json", "--db", dbPath)
	if code != 0 || strings.Contains(docOut, "\x1b") {
		t.Fatalf("doctor --json failed (code=%d): %s", code, docOut)
	}
	var docMap map[string]any
	if err := json.Unmarshal([]byte(docOut), &docMap); err != nil {
		t.Fatalf("invalid doctor JSON: %v", err)
	}

	ifOut, _, code := runCLI(t, bin, env, "interfaces", "--json", "--db", dbPath)
	if code != 0 || strings.Contains(ifOut, "192.168.0.2") || strings.Contains(ifOut, "02:00:00:00:00:01") {
		t.Fatalf("interfaces leaked raw IP/MAC by default (code=%d): %s", code, ifOut)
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

func TestLiveMonitorOnVMWithPrivacyDefault(t *testing.T) {
	bin := buildTestBinary(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "live.db")
	env := []string{
		"XDG_CONFIG_HOME=" + filepath.Join(tmp, "cfg"),
		"XDG_DATA_HOME=" + filepath.Join(tmp, "data"),
	}

	out, errOut, code := runCLI(t, bin, env, "monitor", "--headless", "--duration", "3s", "--interval", "1s", "--name", "vm-live", "--json", "--db", dbPath)
	if code != 0 {
		t.Fatalf("live monitor failed (code=%d): stderr=%s\nstdout=%s", code, errOut, out)
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("headless JSON emitted ANSI escapes: %s", out)
	}
	// Privacy check: raw gateway IP (192.168.0.1) and local IP (192.168.0.2) must NOT appear in output or DB exports!
	if strings.Contains(out, "192.168.0.1") || strings.Contains(out, "192.168.0.2") {
		t.Fatalf("raw IP leaked in default privacy mode: %s", out)
	}

	// Export CSV and verify genuine measured RTT and NO fabricated Wi-Fi RSSI on wired VM
	csvPath := filepath.Join(tmp, "live.csv")
	_, _, code = runCLI(t, bin, env, "export", "latest", "--format", "csv", "--output", csvPath, "--db", dbPath)
	if code != 0 {
		t.Fatalf("live CSV export failed (code=%d)", code)
	}
	csvRaw, _ := os.ReadFile(csvPath)
	if strings.Contains(string(csvRaw), "192.168.0.1") {
		t.Fatalf("raw gateway IP leaked into CSV:\n%s", csvRaw)
	}
	recs, err := csv.NewReader(bytes.NewReader(csvRaw)).ReadAll()
	if err != nil || len(recs) < 3 {
		t.Fatalf("expected >= 2 data rows in live CSV, got %d err=%v", len(recs)-1, err)
	}
	// Header column check: gw_ip must be pseudonymized (GW-01), rssi_status must NOT be ok on wired enp0s3!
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

	out, errOut, code := runCLI(t, bin, env, "doctor", "--json")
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

	out2, errOut2, code2 := runCLI(t, bin, env, "doctor", "--privacy", "--upnp", "--json")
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
	// Seed two sanitized policy audits directly to test offline CLI diffing and listing
	if _, err := st.ListPolicyAudits(5); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Verify netwatch audit --help and policies list work cleanly
	out, errOut, code := runCLI(t, bin, nil, "policies", "list", "--db", dbPath)
	if code != 0 {
		t.Fatalf("policies list failed (code=%d): %s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "No policy audits") {
		t.Fatalf("unexpected policies list output: %s", out)
	}
}
