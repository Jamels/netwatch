package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultConfigValidatesAndRoundTripsTOML(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config must validate: %v", err)
	}
	if cfg.General.RawIdentifiers || cfg.General.LivePrivacy {
		t.Fatal("raw_identifiers and live_privacy must default to false")
	}
	if cfg.Probes.PublicIPEnabled || cfg.Probes.NearbyScanEnabled || cfg.Probes.UPnPDiscoveryEnabled {
		t.Fatal("optional active/UPnP probes must default to disabled")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	cfg.General.Theme = "minimal"
	cfg.General.LivePrivacy = true
	cfg.Probes.UPnPDiscoveryEnabled = true
	cfg.Sampling.Interval = Duration{2 * time.Second}
	cfg.Themes["neon-grid"] = ThemeTokens{
		Background: "#000000",
		Accent:     "#00FFFF",
		Foreground: "#FFFFFF",
	}
	if err := cfg.SetAPAlias("AA-BB-CC-11-22-33", "Office Ceiling AP"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.SetRouterAlias("192.168.1.1", "Basement Edge"); err != nil {
		t.Fatal(err)
	}

	if err := cfg.Save(path); err != nil {
		t.Fatalf("save failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 config permissions, got %o", info.Mode().Perm())
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if loaded.General.Theme != "minimal" || !loaded.General.LivePrivacy || !loaded.Probes.UPnPDiscoveryEnabled {
		t.Fatalf("expected round-tripped general/upnp fields, got %+v %+v", loaded.General, loaded.Probes)
	}
	if loaded.Sampling.Interval.Duration != 2*time.Second {
		t.Fatalf("expected 2s interval, got %s", loaded.Sampling.Interval.Duration)
	}
	if loaded.Themes["neon-grid"].Accent != "#00FFFF" {
		t.Fatalf("expected custom theme loaded, got %+v", loaded.Themes["neon-grid"])
	}
	if got, ok := loaded.Aliases.ResolveAPAlias("aa:bb:cc:11:22:33"); !ok || got != "Office Ceiling AP" {
		t.Fatalf("expected AP alias resolved case-insensitively, got (%q, %v)", got, ok)
	}
	if got, ok := loaded.Aliases.ResolveRouterAlias("", "192.168.1.1"); !ok || got != "Basement Edge" {
		t.Fatalf("expected router IP alias resolved, got (%q, %v)", got, ok)
	}
	if !loaded.RemoveAlias("AA:BB:CC:11:22:33") {
		t.Fatal("expected RemoveAlias to remove AP alias")
	}
	if _, ok := loaded.Aliases.ResolveAPAlias("aa:bb:cc:11:22:33"); ok {
		t.Fatal("expected removed AP alias not found")
	}
}

func TestConfigValidationRejectsBadValues(t *testing.T) {
	cfg := Default()
	cfg.Sampling.Interval = Duration{10 * time.Millisecond}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for too-small interval")
	}

	cfg = Default()
	cfg.Thresholds.WeakSignalClearDBm = -75 // lower than -72 -> invalid hysteresis
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid hysteresis")
	}

	cfg = Default()
	cfg.Probes.ProbeMode = "invalid"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid probe mode")
	}
}

func TestLoadMissingDefaultReturnsDefaults(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("unexpected error loading missing default config: %v", err)
	}
	if cfg.General.Theme != "cyberpunk" {
		t.Fatalf("expected cyberpunk default theme, got %q", cfg.General.Theme)
	}
}

func TestTransparencyConfigDefaultsAndValidation(t *testing.T) {
	cfg := Default()
	if cfg.Transparency.Timeout.Duration != 2500*time.Millisecond {
		t.Fatalf("unexpected default transparency timeout: %s", cfg.Transparency.Timeout.Duration)
	}
	if len(cfg.Transparency.ApprovedDNSDomains) == 0 || len(cfg.Transparency.ApprovedProtocols) == 0 {
		t.Fatal("expected non-empty default approved DNS domains and protocols")
	}
	if !cfg.Transparency.SysProxyCheck {
		t.Fatal("expected sys_proxy_check enabled by default")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	raw := `
[transparency]
timeout = "1500ms"
approved_dns_domains = ["example.org"]
approved_tls_targets = ["example.org:443"]
approved_http_check_url = "https://example.org/generate_204"
sys_proxy_check = false

[[transparency.approved_protocols]]
name = "HTTPS"
target = "example.org"
port = 443
`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.Transparency.Timeout.Duration != 1500*time.Millisecond {
		t.Fatalf("expected 1500ms, got %s", loaded.Transparency.Timeout.Duration)
	}
	if loaded.Transparency.SysProxyCheck {
		t.Fatal("expected sys_proxy_check=false from TOML")
	}
	if len(loaded.Transparency.ApprovedProtocols) != 1 || loaded.Transparency.ApprovedProtocols[0].Target != "example.org" {
		t.Fatalf("unexpected protocols: %+v", loaded.Transparency.ApprovedProtocols)
	}

	bad := Default()
	bad.Transparency.Timeout = Duration{50 * time.Millisecond}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected validation error for short transparency timeout")
	}

	badURL := Default()
	badURL.Transparency.ApprovedHTTPCheckURL = "ftp://example.com"
	if err := badURL.Validate(); err == nil {
		t.Fatal("expected validation error for non-HTTP check URL")
	}

	badPort := Default()
	badPort.Transparency.ApprovedProtocols = []TransparencyProtocolTarget{{Name: "Bad", Target: "example.com", Port: 70000}}
	if err := badPort.Validate(); err == nil {
		t.Fatal("expected validation error for invalid protocol port")
	}
}

