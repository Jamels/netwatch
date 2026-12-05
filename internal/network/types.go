package network

import "time"

// MetricStatus captures whether a measurement succeeded or why it could not be obtained.
type MetricStatus string

const (
	StatusOK               MetricStatus = "ok"
	StatusUnavailable      MetricStatus = "unavailable"
	StatusUnsupported      MetricStatus = "unsupported"
	StatusPermissionDenied MetricStatus = "permission_denied"
	StatusTimeout          MetricStatus = "timeout"
	StatusError            MetricStatus = "error"
)

// IsAvailable reports whether the metric holds a valid measured value.
func (s MetricStatus) IsAvailable() bool {
	return s == StatusOK
}

// IsAttemptedFailure reports whether a probe ran and failed/timed out (as opposed to unsupported/disabled).
func (s MetricStatus) IsAttemptedFailure() bool {
	return s == StatusTimeout || s == StatusError
}

// IntMetric stores an integer measurement with provenance and status.
type IntMetric struct {
	Value     int          `json:"value"`
	Unit      string       `json:"unit,omitempty"`
	Source    string       `json:"source,omitempty"`
	Status    MetricStatus `json:"status"`
	Timestamp time.Time    `json:"timestamp"`
	Reason    string       `json:"reason,omitempty"`
}

// FloatMetric stores a floating-point measurement with provenance and status.
type FloatMetric struct {
	Value     float64      `json:"value"`
	Unit      string       `json:"unit,omitempty"`
	Source    string       `json:"source,omitempty"`
	Status    MetricStatus `json:"status"`
	Timestamp time.Time    `json:"timestamp"`
	Reason    string       `json:"reason,omitempty"`
}

// StringMetric stores a textual measurement or identifier with provenance and status.
type StringMetric struct {
	Value     string       `json:"value"`
	Unit      string       `json:"unit,omitempty"`
	Source    string       `json:"source,omitempty"`
	Status    MetricStatus `json:"status"`
	Timestamp time.Time    `json:"timestamp"`
	Reason    string       `json:"reason,omitempty"`
}

func OKInt(val int, unit, source string, ts time.Time) IntMetric {
	return IntMetric{Value: val, Unit: unit, Source: source, Status: StatusOK, Timestamp: ts}
}

func MissingInt(unit, source string, status MetricStatus, reason string, ts time.Time) IntMetric {
	return IntMetric{Unit: unit, Source: source, Status: status, Reason: reason, Timestamp: ts}
}

func OKFloat(val float64, unit, source string, ts time.Time) FloatMetric {
	return FloatMetric{Value: val, Unit: unit, Source: source, Status: StatusOK, Timestamp: ts}
}

func MissingFloat(unit, source string, status MetricStatus, reason string, ts time.Time) FloatMetric {
	return FloatMetric{Unit: unit, Source: source, Status: status, Reason: reason, Timestamp: ts}
}

func OKString(val, source string, ts time.Time) StringMetric {
	return StringMetric{Value: val, Source: source, Status: StatusOK, Timestamp: ts}
}

func MissingString(source string, status MetricStatus, reason string, ts time.Time) StringMetric {
	return StringMetric{Source: source, Status: status, Reason: reason, Timestamp: ts}
}

// ConnectivityStatus classifies overall reachability derived from route, gateway, and external probes.
type ConnectivityStatus string

const (
	ConnOnline    ConnectivityStatus = "online"
	ConnDegraded  ConnectivityStatus = "degraded"
	ConnLocalOnly ConnectivityStatus = "local_only"
	ConnOffline   ConnectivityStatus = "offline"
	ConnUnknown   ConnectivityStatus = "unknown"
)

// NearbyAP describes an observed neighboring wireless BSS when nearby scanning is enabled.
type NearbyAP struct {
	SSID            string `json:"ssid"`
	BSSID           string `json:"bssid"`
	RSSI            int    `json:"rssi_dbm"`
	Channel         int    `json:"channel"`
	FrequencyMHz    int    `json:"frequency_mhz"`
	Band            string `json:"band"`
	ChannelWidthMHz int    `json:"channel_width_mhz,omitempty"`
	Standard        string `json:"standard,omitempty"`
}

// WirelessMetrics captures connected RF and 802.11 link metrics for a single sample.
type WirelessMetrics struct {
	Interface         StringMetric `json:"interface"`
	PowerOn           bool         `json:"power_on"`
	Associated        bool         `json:"associated"`
	SSID              StringMetric `json:"ssid"`
	BSSID             StringMetric `json:"bssid"`
	BSSIDVendor       StringMetric `json:"bssid_vendor"`
	APAlias           StringMetric `json:"ap_alias"`
	Security          StringMetric `json:"security"`
	RSSI              IntMetric    `json:"rssi"`
	NoiseFloor        IntMetric    `json:"noise_floor"`
	SNR               IntMetric    `json:"snr"`
	FrequencyMHz      IntMetric    `json:"frequency_mhz"`
	Band              StringMetric `json:"band"`
	Channel           IntMetric    `json:"channel"`
	ChannelWidthMHz   IntMetric    `json:"channel_width_mhz"`
	TxRateMbps        FloatMetric  `json:"tx_rate_mbps"`
	RxRateMbps        FloatMetric  `json:"rx_rate_mbps"`
	Standard          StringMetric `json:"standard"`
	NearbyAPCount     IntMetric    `json:"nearby_ap_count"`
	ChannelCongestion StringMetric `json:"channel_congestion"`
	NearbyAPs         []NearbyAP   `json:"nearby_aps,omitempty"`
}

// PerfMetrics captures L3/DNS/gateway/router/optional active performance metrics for a single sample.
type PerfMetrics struct {
	ActiveInterface     StringMetric `json:"active_interface"`
	InterfaceType       string       `json:"interface_type,omitempty"`
	IsVPN               bool         `json:"is_vpn,omitempty"`
	GatewayIP           StringMetric `json:"gateway_ip"`
	GatewayMAC          StringMetric `json:"gateway_mac"`
	RouterVendor        StringMetric `json:"router_vendor"`
	RouterModel         StringMetric `json:"router_model"`
	RouterAlias         StringMetric `json:"router_alias"`
	TopologyNote        string       `json:"topology_note,omitempty"`
	GatewayRTT          FloatMetric  `json:"gateway_rtt"`
	ExternalTarget      string       `json:"external_target"`
	ExternalRTT         FloatMetric  `json:"external_rtt"`
	DNSTarget           string       `json:"dns_target"`
	DNSRTT              FloatMetric  `json:"dns_rtt"`
	DefaultRouteChanged bool         `json:"default_route_changed"`
	PublicIP            StringMetric `json:"public_ip"`
	IperfThroughputMbps FloatMetric  `json:"iperf_throughput_mbps"`
}

// Sample is a complete timestamped measurement point recorded during a session or live view.
type Sample struct {
	Seq            int64              `json:"seq"`
	Timestamp      time.Time          `json:"timestamp"`
	ElapsedMs      int64              `json:"elapsed_ms"`
	MarkerID       int64              `json:"marker_id,omitempty"`
	MarkerLabel    string             `json:"marker_label,omitempty"`
	InterfaceName  string             `json:"interface_name"`
	Connectivity   ConnectivityStatus `json:"connectivity"`
	Wireless       WirelessMetrics    `json:"wireless"`
	Perf           PerfMetrics        `json:"perf"`
	Delayed        bool               `json:"delayed"`
	MissedBefore   int                `json:"missed_before"`
	IsDemo         bool               `json:"is_demo"`
	RawIdentifiers bool               `json:"raw_identifiers"`
}

// Clone returns a deep copy of Sample so live-display and stored-redacted copies never alias slices.
func (s Sample) Clone() Sample {
	cp := s
	if len(s.Wireless.NearbyAPs) > 0 {
		cp.Wireless.NearbyAPs = append([]NearbyAP(nil), s.Wireless.NearbyAPs...)
	}
	return cp
}

// SessionStatus represents the lifecycle state of a persisted survey or monitoring session.
type SessionStatus string

const (
	SessionRecording   SessionStatus = "recording"
	SessionPaused      SessionStatus = "paused"
	SessionCompleted   SessionStatus = "completed"
	SessionInterrupted SessionStatus = "interrupted"
)

// SessionMode describes the invocation mode that created a session.
type SessionMode string

const (
	ModeDashboard SessionMode = "dashboard"
	ModeSurvey    SessionMode = "survey"
	ModeMonitor   SessionMode = "monitor"
	ModeDemo      SessionMode = "demo"
)

// Session represents a persisted NetWatch survey or monitoring recording.
type Session struct {
	ID             string        `json:"id"`
	Name           string        `json:"name"`
	Mode           SessionMode   `json:"mode"`
	Status         SessionStatus `json:"status"`
	IsDemo         bool          `json:"is_demo"`
	RawIdentifiers bool          `json:"raw_identifiers"`
	InterfaceName  string        `json:"interface_name"`
	OS             string        `json:"os"`
	Arch           string        `json:"arch"`
	AppVersion     string        `json:"app_version"`
	StartedAt      time.Time     `json:"started_at"`
	EndedAt        *time.Time    `json:"ended_at,omitempty"`
	DurationMs     int64         `json:"duration_ms"`
	SampleCount    int64         `json:"sample_count"`
	MissedTicks    int64         `json:"missed_ticks"`
}

// SessionConfig stores the exact sampling & probe configuration active for a session.
type SessionConfig struct {
	IntervalMs           int64   `json:"interval_ms"`
	DNSIntervalMs        int64   `json:"dns_interval_ms"`
	ProbeTimeoutMs       int64   `json:"probe_timeout_ms"`
	ProbeMode            string  `json:"probe_mode"`
	ExternalTarget       string  `json:"external_target"`
	ExternalDisabled     bool    `json:"external_disabled"`
	DNSTarget            string  `json:"dns_target"`
	DNSDisabled          bool    `json:"dns_disabled"`
	PublicIPEnabled      bool    `json:"public_ip_enabled"`
	NearbyScanEnabled    bool    `json:"nearby_scan_enabled"`
	UPnPDiscoveryEnabled bool    `json:"upnp_discovery_enabled,omitempty"`
	IperfServer          string  `json:"iperf_server,omitempty"`
	WeakSignalDBm        int     `json:"weak_signal_dbm"`
	HighLatencyExtMs     float64 `json:"high_latency_ext_ms"`
	HighLatencyGWMs      float64 `json:"high_latency_gw_ms"`
	PacketLossWarnPct    float64 `json:"packet_loss_warn_pct"`
	PacketLossWindow     int     `json:"packet_loss_window"`
	DisconnectThreshold  int     `json:"disconnect_threshold"`
}

// CapabilityItem documents support status and remediation for a single platform metric or probe.
type CapabilityItem struct {
	Name        string       `json:"name"`
	Category    string       `json:"category"`
	Status      MetricStatus `json:"status"`
	Source      string       `json:"source"`
	Description string       `json:"description"`
	Remediation string       `json:"remediation,omitempty"`
}

// CapabilityReport summarizes platform and probe capabilities at session start or during doctor checks.
type CapabilityReport struct {
	OS              string           `json:"os"`
	Arch            string           `json:"arch"`
	Hostname        string           `json:"hostname,omitempty"`
	WirelessBackend string           `json:"wireless_backend"`
	RouteBackend    string           `json:"route_backend"`
	ICMPBackend     string           `json:"icmp_backend"`
	Iperf3Available bool             `json:"iperf3_available"`
	Items           []CapabilityItem `json:"items"`
	Warnings        []string         `json:"warnings,omitempty"`
}

// LocationMarker records a single physical visit interval to a user-labeled location.
type LocationMarker struct {
	ID             int64      `json:"id"`
	SessionID      string     `json:"session_id"`
	Label          string     `json:"label"`
	VisitIndex     int        `json:"visit_index"`
	StartedAt      time.Time  `json:"started_at"`
	EndedAt        *time.Time `json:"ended_at,omitempty"`
	ElapsedStartMs int64      `json:"elapsed_start_ms"`
	ElapsedEndMs   *int64     `json:"elapsed_end_ms,omitempty"`
	Removed        bool       `json:"removed"`
}

// EventSeverity classifies the importance of an event.
type EventSeverity string

const (
	SeverityInit EventSeverity = "INIT"
	SeverityInfo EventSeverity = "INFO"
	SeverityRoam EventSeverity = "ROAM"
	SeverityWarn EventSeverity = "WARN"
	SeverityCrit EventSeverity = "CRIT"
)

// Event captures a state transition, anomaly, or lifecycle marker in a session.
// LiveMessage is strictly transient for unredacted local dashboard rendering and is never serialized to JSON or SQLite.
type Event struct {
	ID          int64         `json:"id"`
	SessionID   string        `json:"session_id"`
	Timestamp   time.Time     `json:"timestamp"`
	ElapsedMs   int64         `json:"elapsed_ms"`
	Severity    EventSeverity `json:"severity"`
	Type        string        `json:"type"`
	Message     string        `json:"message"`
	LiveMessage string        `json:"-"`
	Observation string        `json:"observation,omitempty"`
	Explanation string        `json:"explanation,omitempty"`
	MarkerID    int64         `json:"marker_id,omitempty"`
	MarkerLabel string        `json:"marker_label,omitempty"`
	DurationMs  int64         `json:"duration_ms,omitempty"`
}

// SessionData bundles a session with all associated configuration, capabilities, markers, samples, and events.
type SessionData struct {
	Session      Session          `json:"session"`
	Config       SessionConfig    `json:"config"`
	Capabilities CapabilityReport `json:"capabilities"`
	Markers      []LocationMarker `json:"markers"`
	Samples      []Sample         `json:"samples"`
	Events       []Event          `json:"events"`
}
