package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/Jamels/netwatch/internal/oui"
	"github.com/Jamels/netwatch/internal/privacy"
)

// Duration wraps time.Duration for clean TOML and JSON string serialization (e.g. "1s").
type Duration struct {
	time.Duration
}

func (d Duration) MarshalText() ([]byte, error) {
	return []byte(d.Duration.String()), nil
}

func (d *Duration) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	if s == "" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = parsed
	return nil
}

type GeneralConfig struct {
	Theme          string `toml:"theme"`
	NoColor        bool   `toml:"no_color"`
	ASCII          bool   `toml:"ascii"`
	LivePrivacy    bool   `toml:"live_privacy"`
	RawIdentifiers bool   `toml:"raw_identifiers"`
	RetentionDays  int    `toml:"retention_days"`
}

type SamplingConfig struct {
	Interval           Duration `toml:"interval"`
	DNSInterval        Duration `toml:"dns_interval"`
	NearbyScanInterval Duration `toml:"nearby_scan_interval"`
	PublicIPInterval   Duration `toml:"public_ip_interval"`
	ProbeTimeout       Duration `toml:"probe_timeout"`
	RingBufferSize     int      `toml:"ring_buffer_size"`
}

type ProbesConfig struct {
	ExternalTarget        string `toml:"external_target"`
	DisableExternalProbe  bool   `toml:"disable_external_probe"`
	DNSTarget             string `toml:"dns_target"`
	DisableDNSProbe       bool   `toml:"disable_dns_probe"`
	ProbeMode             string `toml:"probe_mode"` // auto | icmp | ping | tcp
	TCPFallbackPort       int    `toml:"tcp_fallback_port"`
	PublicIPEnabled       bool   `toml:"public_ip_enabled"`
	PublicIPEndpoint      string `toml:"public_ip_endpoint"`
	NearbyScanEnabled     bool   `toml:"nearby_scan_enabled"`
	UPnPDiscoveryEnabled  bool   `toml:"upnp_discovery_enabled"`
	IperfServer           string `toml:"iperf_server"`
}

// AliasesConfig stores optional user-assigned friendly names for access points (by BSSID)
// and routers/gateways (by MAC address or gateway IP).
type AliasesConfig struct {
	AccessPoints map[string]string `toml:"access_points"`
	Routers      map[string]string `toml:"routers"`
}

type ThresholdsConfig struct {
	WeakSignalDBm         int     `toml:"weak_signal_dbm"`
	WeakSignalClearDBm    int     `toml:"weak_signal_clear_dbm"`
	WeakSignalSamples     int     `toml:"weak_signal_samples"`
	HighLatencyExtMs      float64 `toml:"high_latency_ext_ms"`
	HighLatencyExtClearMs float64 `toml:"high_latency_ext_clear_ms"`
	HighLatencyGWMs       float64 `toml:"high_latency_gw_ms"`
	HighLatencyGWClearMs  float64 `toml:"high_latency_gw_clear_ms"`
	HighLatencySamples    int     `toml:"high_latency_samples"`
	PacketLossWindow      int     `toml:"packet_loss_window"`
	PacketLossWarnPct     float64 `toml:"packet_loss_warn_pct"`
	PacketLossClearPct    float64 `toml:"packet_loss_clear_pct"`
	DisconnectSamples     int     `toml:"disconnect_samples"`
	DNSFailureSamples     int     `toml:"dns_failure_samples"`
}

// ThemeTokens defines customizable hex/ANSI color tokens for user-defined themes.
type ThemeTokens struct {
	Name       string `toml:"name"`
	Background string `toml:"background"`
	Surface    string `toml:"surface"`
	Border     string `toml:"border"`
	Accent     string `toml:"accent"`
	Secondary  string `toml:"secondary"`
	Healthy    string `toml:"healthy"`
	Warning    string `toml:"warning"`
	Critical   string `toml:"critical"`
	Foreground string `toml:"foreground"`
	Muted      string `toml:"muted"`
}

// TransparencyProtocolTarget configures one approved protocol reachability probe target.
type TransparencyProtocolTarget struct {
	Name   string `toml:"name"`
	Target string `toml:"target"`
	Port   int    `toml:"port"`
}

// TransparencyConfig configures bounded, non-invasive network transparency audits.
type TransparencyConfig struct {
	Timeout              Duration                     `toml:"timeout"`
	ApprovedDNSDomains   []string                     `toml:"approved_dns_domains"`
	ApprovedTLSTargets   []string                     `toml:"approved_tls_targets"`
	ApprovedHTTPCheckURL string                       `toml:"approved_http_check_url"`
	ApprovedProtocols    []TransparencyProtocolTarget `toml:"approved_protocols"`
	SysProxyCheck        bool                         `toml:"sys_proxy_check"`
}

// Config is the root NetWatch configuration.
type Config struct {
	General      GeneralConfig          `toml:"general"`
	Sampling     SamplingConfig         `toml:"sampling"`
	Probes       ProbesConfig           `toml:"probes"`
	Transparency TransparencyConfig     `toml:"transparency"`
	Aliases      AliasesConfig          `toml:"aliases"`
	Thresholds   ThresholdsConfig       `toml:"thresholds"`
	Themes       map[string]ThemeTokens `toml:"themes"`
}

// Default returns a safe, privacy-preserving baseline Config.
func Default() Config {
	return Config{
		General: GeneralConfig{
			Theme:          "cyberpunk",
			NoColor:        os.Getenv("NO_COLOR") != "",
			ASCII:          false,
			LivePrivacy:    false,
			RawIdentifiers: false,
			RetentionDays:  90,
		},
		Sampling: SamplingConfig{
			Interval:           Duration{1 * time.Second},
			DNSInterval:        Duration{5 * time.Second},
			NearbyScanInterval: Duration{15 * time.Second},
			PublicIPInterval:   Duration{60 * time.Second},
			ProbeTimeout:       Duration{800 * time.Millisecond},
			RingBufferSize:     3600,
		},
		Probes: ProbesConfig{
			ExternalTarget:       "1.1.1.1",
			DisableExternalProbe: false,
			DNSTarget:            "example.com",
			DisableDNSProbe:      false,
			ProbeMode:            "auto",
			TCPFallbackPort:      443,
			PublicIPEnabled:      false,
			PublicIPEndpoint:     "https://api.ipify.org",
			NearbyScanEnabled:    false,
			UPnPDiscoveryEnabled: false,
			IperfServer:          "",
		},
		Transparency: TransparencyConfig{
			Timeout:              Duration{2500 * time.Millisecond},
			ApprovedDNSDomains:   []string{"example.com", "one.one.one.one"},
			ApprovedTLSTargets:   []string{"example.com:443", "one.one.one.one:443"},
			ApprovedHTTPCheckURL: "http://connectivitycheck.gstatic.com/generate_204",
			ApprovedProtocols: []TransparencyProtocolTarget{
				{Name: "HTTP", Target: "example.com", Port: 80},
				{Name: "HTTPS", Target: "example.com", Port: 443},
				{Name: "DNS-over-TLS", Target: "1.1.1.1", Port: 853},
				{Name: "SSH", Target: "github.com", Port: 22},
			},
			SysProxyCheck: true,
		},
		Aliases: AliasesConfig{
			AccessPoints: map[string]string{},
			Routers:      map[string]string{},
		},
		Thresholds: ThresholdsConfig{
			WeakSignalDBm:         -72,
			WeakSignalClearDBm:    -67,
			WeakSignalSamples:     3,
			HighLatencyExtMs:      100,
			HighLatencyExtClearMs: 80,
			HighLatencyGWMs:       30,
			HighLatencyGWClearMs:  20,
			HighLatencySamples:    3,
			PacketLossWindow:      10,
			PacketLossWarnPct:     10,
			PacketLossClearPct:    2,
			DisconnectSamples:     3,
			DNSFailureSamples:     2,
		},
		Themes: map[string]ThemeTokens{},
	}
}

// DefaultConfigDir returns the OS-standard directory for NetWatch configuration files.
func DefaultConfigDir() (string, error) {
	return defaultDirFor("config")
}

// DefaultDataDir returns the OS-standard directory for NetWatch SQLite recordings.
func DefaultDataDir() (string, error) {
	return defaultDirFor("data")
}

func defaultDirFor(kind string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "NetWatch"), nil
	}
	if kind == "config" {
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			return filepath.Join(xdg, "netwatch"), nil
		}
		return filepath.Join(home, ".config", "netwatch"), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, "netwatch"), nil
	}
	return filepath.Join(home, ".local", "share", "netwatch"), nil
}

// DefaultConfigPath returns the default config.toml path.
func DefaultConfigPath() (string, error) {
	dir, err := DefaultConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.toml"), nil
}

// DefaultDBPath returns the default SQLite database path.
func DefaultDBPath() (string, error) {
	dir, err := DefaultDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "netwatch.db"), nil
}

// EnsureDir creates a directory with owner-only permissions (0700).
func EnsureDir(dir string) error {
	if dir == "" {
		return errors.New("directory path cannot be empty")
	}
	return os.MkdirAll(dir, privacy.OwnerDirPerm)
}

// Load loads configuration from path (or the default path when path is empty).
// When path is empty and the default file does not exist, Default() is returned without error.
func Load(path string) (Config, error) {
	cfg := Default()
	explicit := strings.TrimSpace(path) != ""
	target := strings.TrimSpace(path)
	if !explicit {
		defPath, err := DefaultConfigPath()
		if err != nil {
			return cfg, nil
		}
		target = defPath
	}

	data, err := os.ReadFile(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config %s: %w", target, err)
	}
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", target, err)
	}
	if cfg.Themes == nil {
		cfg.Themes = map[string]ThemeTokens{}
	}
	if cfg.Aliases.AccessPoints == nil {
		cfg.Aliases.AccessPoints = map[string]string{}
	}
	if cfg.Aliases.Routers == nil {
		cfg.Aliases.Routers = map[string]string{}
	}
	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("invalid config %s: %w", target, err)
	}
	return cfg, nil
}

// ResolveAPAlias returns any manually assigned friendly name for bssid (case- and format-insensitive).
func (a AliasesConfig) ResolveAPAlias(bssid string) (string, bool) {
	if len(a.AccessPoints) == 0 || strings.TrimSpace(bssid) == "" {
		return "", false
	}
	norm, _, ok := oui.NormalizeMAC(bssid)
	if !ok {
		norm = strings.ToLower(strings.TrimSpace(bssid))
	}
	for k, v := range a.AccessPoints {
		kn, _, kok := oui.NormalizeMAC(k)
		if !kok {
			kn = strings.ToLower(strings.TrimSpace(k))
		}
		if kn == norm {
			clean := privacy.SanitizeTerminal(strings.TrimSpace(v))
			if clean != "" {
				return clean, true
			}
		}
	}
	return "", false
}

// ResolveRouterAlias returns a user-assigned router alias by gateway MAC first, then gateway IP.
func (a AliasesConfig) ResolveRouterAlias(gwMAC, gwIP string) (string, bool) {
	if len(a.Routers) == 0 {
		return "", false
	}
	if strings.TrimSpace(gwMAC) != "" {
		normMAC, _, ok := oui.NormalizeMAC(gwMAC)
		if !ok {
			normMAC = strings.ToLower(strings.TrimSpace(gwMAC))
		}
		for k, v := range a.Routers {
			if kn, _, kok := oui.NormalizeMAC(k); kok && kn == normMAC {
				if clean := privacy.SanitizeTerminal(strings.TrimSpace(v)); clean != "" {
					return clean, true
				}
			}
		}
	}
	if ip := net.ParseIP(strings.TrimSpace(gwIP)); ip != nil {
		wantIP := ip.String()
		for k, v := range a.Routers {
			if kip := net.ParseIP(strings.TrimSpace(k)); kip != nil && kip.String() == wantIP {
				if clean := privacy.SanitizeTerminal(strings.TrimSpace(v)); clean != "" {
					return clean, true
				}
			}
		}
	}
	return "", false
}

// Clone returns a deep copy of AliasesConfig safe for concurrent handoff.
func (a AliasesConfig) Clone() AliasesConfig {
	out := AliasesConfig{
		AccessPoints: make(map[string]string, len(a.AccessPoints)),
		Routers:      make(map[string]string, len(a.Routers)),
	}
	for k, v := range a.AccessPoints {
		out.AccessPoints[k] = v
	}
	for k, v := range a.Routers {
		out.Routers[k] = v
	}
	return out
}

// SetAPAlias stores a normalized BSSID -> sanitized name alias in config.
func (c *Config) SetAPAlias(bssid, name string) error {
	norm, _, ok := oui.NormalizeMAC(bssid)
	if !ok {
		return fmt.Errorf("invalid AP BSSID / MAC %q (expected MAC like aa:bb:cc:dd:ee:ff)", bssid)
	}
	clean := privacy.SanitizeTerminal(strings.TrimSpace(name))
	if clean == "" {
		return errors.New("alias name cannot be empty")
	}
	if c.Aliases.AccessPoints == nil {
		c.Aliases.AccessPoints = map[string]string{}
	}
	// Replace any existing differently formatted key for the same MAC
	for k := range c.Aliases.AccessPoints {
		if kn, _, kok := oui.NormalizeMAC(k); kok && kn == norm {
			delete(c.Aliases.AccessPoints, k)
		}
	}
	c.Aliases.AccessPoints[norm] = clean
	return nil
}

// SetRouterAlias stores a normalized gateway MAC or IP -> sanitized name alias in config.
func (c *Config) SetRouterAlias(key, name string) error {
	clean := privacy.SanitizeTerminal(strings.TrimSpace(name))
	if clean == "" {
		return errors.New("alias name cannot be empty")
	}
	var canonicalKey string
	if norm, _, ok := oui.NormalizeMAC(key); ok {
		canonicalKey = norm
	} else if ip := net.ParseIP(strings.TrimSpace(key)); ip != nil {
		canonicalKey = ip.String()
	} else {
		return fmt.Errorf("invalid router key %q (expected MAC address or IP address)", key)
	}
	if c.Aliases.Routers == nil {
		c.Aliases.Routers = map[string]string{}
	}
	for k := range c.Aliases.Routers {
		if kn, _, kok := oui.NormalizeMAC(k); kok && kn == canonicalKey {
			delete(c.Aliases.Routers, k)
		} else if kip := net.ParseIP(strings.TrimSpace(k)); kip != nil && kip.String() == canonicalKey {
			delete(c.Aliases.Routers, k)
		}
	}
	c.Aliases.Routers[canonicalKey] = clean
	return nil
}

// RemoveAlias removes any AP or router alias matching key (normalized MAC or IP).
func (c *Config) RemoveAlias(key string) bool {
	removed := false
	normMAC, _, isMAC := oui.NormalizeMAC(key)
	parsedIP := net.ParseIP(strings.TrimSpace(key))
	trimmed := strings.ToLower(strings.TrimSpace(key))

	for k := range c.Aliases.AccessPoints {
		if isMAC {
			if kn, _, kok := oui.NormalizeMAC(k); kok && kn == normMAC {
				delete(c.Aliases.AccessPoints, k)
				removed = true
			}
		} else if strings.ToLower(strings.TrimSpace(k)) == trimmed {
			delete(c.Aliases.AccessPoints, k)
			removed = true
		}
	}
	for k := range c.Aliases.Routers {
		if isMAC {
			if kn, _, kok := oui.NormalizeMAC(k); kok && kn == normMAC {
				delete(c.Aliases.Routers, k)
				removed = true
			}
		} else if parsedIP != nil {
			if kip := net.ParseIP(strings.TrimSpace(k)); kip != nil && kip.String() == parsedIP.String() {
				delete(c.Aliases.Routers, k)
				removed = true
			}
		} else if strings.ToLower(strings.TrimSpace(k)) == trimmed {
			delete(c.Aliases.Routers, k)
			removed = true
		}
	}
	return removed
}

// Save writes cfg to path using owner-only permissions (0600).
func (c Config) Save(path string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if err := EnsureDir(filepath.Dir(path)); err != nil {
		return err
	}
	data, err := toml.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, privacy.OwnerFilePerm)
}

// Validate checks configuration constraints and threshold invariants.
func (c Config) Validate() error {
	if c.Sampling.Interval.Duration < 100*time.Millisecond {
		return fmt.Errorf("sampling.interval (%s) must be >= 100ms", c.Sampling.Interval.Duration)
	}
	if c.Sampling.ProbeTimeout.Duration < 50*time.Millisecond {
		return fmt.Errorf("sampling.probe_timeout (%s) must be >= 50ms", c.Sampling.ProbeTimeout.Duration)
	}
	if c.Sampling.DNSInterval.Duration < c.Sampling.Interval.Duration {
		return fmt.Errorf("sampling.dns_interval (%s) must be >= sampling.interval (%s)",
			c.Sampling.DNSInterval.Duration, c.Sampling.Interval.Duration)
	}
	if c.Sampling.RingBufferSize < 30 {
		return fmt.Errorf("sampling.ring_buffer_size (%d) must be >= 30", c.Sampling.RingBufferSize)
	}
	switch strings.ToLower(c.Probes.ProbeMode) {
	case "auto", "icmp", "ping", "tcp":
	default:
		return fmt.Errorf("probes.probe_mode %q must be one of: auto, icmp, ping, tcp", c.Probes.ProbeMode)
	}
	if c.Probes.TCPFallbackPort < 1 || c.Probes.TCPFallbackPort > 65535 {
		return fmt.Errorf("probes.tcp_fallback_port (%d) must be 1..65535", c.Probes.TCPFallbackPort)
	}
	if c.Thresholds.WeakSignalClearDBm <= c.Thresholds.WeakSignalDBm {
		return fmt.Errorf("thresholds.weak_signal_clear_dbm (%d) must be greater than weak_signal_dbm (%d) for hysteresis",
			c.Thresholds.WeakSignalClearDBm, c.Thresholds.WeakSignalDBm)
	}
	if c.Thresholds.WeakSignalSamples < 1 || c.Thresholds.HighLatencySamples < 1 ||
		c.Thresholds.DisconnectSamples < 1 || c.Thresholds.DNSFailureSamples < 1 {
		return errors.New("debounce sample counts must be >= 1")
	}
	if c.Thresholds.PacketLossWindow < 3 {
		return errors.New("thresholds.packet_loss_window must be >= 3")
	}
	if c.Thresholds.PacketLossClearPct >= c.Thresholds.PacketLossWarnPct {
		return errors.New("thresholds.packet_loss_clear_pct must be < packet_loss_warn_pct")
	}
	if c.Thresholds.HighLatencyExtClearMs >= c.Thresholds.HighLatencyExtMs {
		return errors.New("thresholds.high_latency_ext_clear_ms must be < high_latency_ext_ms")
	}
	if c.Thresholds.HighLatencyGWClearMs >= c.Thresholds.HighLatencyGWMs {
		return errors.New("thresholds.high_latency_gw_clear_ms must be < high_latency_gw_ms")
	}
	if c.General.RetentionDays < 0 {
		return errors.New("general.retention_days cannot be negative")
	}
	if c.Transparency.Timeout.Duration < 250*time.Millisecond {
		return fmt.Errorf("transparency.timeout (%s) must be >= 250ms", c.Transparency.Timeout.Duration)
	}
	if url := strings.TrimSpace(c.Transparency.ApprovedHTTPCheckURL); url != "" &&
		!strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return fmt.Errorf("transparency.approved_http_check_url %q must start with http:// or https://", url)
	}
	for i, p := range c.Transparency.ApprovedProtocols {
		if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Target) == "" {
			return fmt.Errorf("transparency.approved_protocols[%d] requires non-empty name and target", i)
		}
		if p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("transparency.approved_protocols[%d].port (%d) must be 1..65535", i, p.Port)
		}
	}
	return nil
}
