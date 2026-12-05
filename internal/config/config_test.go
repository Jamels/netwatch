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
