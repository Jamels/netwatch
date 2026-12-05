package transparency

import "time"

// EvidenceLevel enforces strict epistemic separation between measured facts and technical possibility.
type EvidenceLevel string

const (
	EvidenceObserved    EvidenceLevel = "observed"
	EvidenceInferred    EvidenceLevel = "inferred"
	EvidenceTheoretical EvidenceLevel = "theoretical"
	EvidenceUnknown     EvidenceLevel = "unknown"
)

// Finding captures a single transparency, restriction, or privacy observation with explicit provenance.
type Finding struct {
	Category string        `json:"category"` // dns, protocol, tls, proxy, captive_portal, visibility
	Level    EvidenceLevel `json:"level"`
	Title    string        `json:"title"`
	Detail   string        `json:"detail"`
	Evidence string        `json:"evidence,omitempty"`
}

// DNSProbeRecord describes one non-invasive DNS query check.
type DNSProbeRecord struct {
	Domain       string        `json:"domain"`
	Addresses    []string      `json:"addresses,omitempty"`
	Status       string        `json:"status"` // ok, nxdomain, sinkhole_suspected, timeout, error
	LatencyMs    float64       `json:"latency_ms"`
	FilteredHint bool          `json:"filtered_hint,omitempty"`
	Level        EvidenceLevel `json:"level"`
	Note         string        `json:"note,omitempty"`
}

// DNSAuditResult summarizes DNS filtering, sinkholing, and encrypted DNS port reachability.
type DNSAuditResult struct {
	Queries         []DNSProbeRecord `json:"queries"`
	DoT853Reachable string           `json:"dot_853_reachable"` // reachable, blocked_or_timeout, refused, unknown
	DoH443Reachable string           `json:"doh_443_reachable"` // reachable, blocked_or_timeout, refused, unknown
	FilteringStatus string           `json:"filtering_status"`  // none_observed, suspected, unknown
	Summary         string           `json:"summary"`
	Level           EvidenceLevel    `json:"level"`
}

// ProtocolProbeResult captures bounded reachability of one approved application/protocol port.
type ProtocolProbeResult struct {
	Name      string        `json:"name"`
	Target    string        `json:"target"`
	Port      int           `json:"port"`
	Transport string        `json:"transport"` // tcp
	Status    string        `json:"status"`    // reachable, refused, timeout, error
	LatencyMs float64       `json:"latency_ms"`
	Level     EvidenceLevel `json:"level"`
	Note      string        `json:"note,omitempty"`
}

// TLSCertAuditResult inspects presented TLS certificates for potential interception indicators.
type TLSCertAuditResult struct {
	Target              string        `json:"target"`
	Reachable           bool          `json:"reachable"`
	TLSVersion          string        `json:"tls_version,omitempty"`
	CipherSuite         string        `json:"cipher_suite,omitempty"`
	ALPN                string        `json:"alpn,omitempty"`
	Subject             string        `json:"subject,omitempty"`
	Issuer              string        `json:"issuer,omitempty"`
	NotBefore           string        `json:"not_before,omitempty"`
	NotAfter            string        `json:"not_after,omitempty"`
	ChainVerified       bool          `json:"chain_verified"`
	InterceptionSuspect bool          `json:"interception_suspect"`
	Level               EvidenceLevel `json:"level"`
	Summary             string        `json:"summary"`
	Error               string        `json:"error,omitempty"`
}

// ProxyAuditResult captures configured local proxies and observed HTTP proxy headers.
type ProxyAuditResult struct {
	ConfiguredEnvVars []string      `json:"configured_env_vars,omitempty"`
	SystemProxyNote   string        `json:"system_proxy_note,omitempty"`
	TransparentProxy  bool          `json:"transparent_proxy"`
	ObservedHeaders   []string      `json:"observed_headers,omitempty"`
	Level             EvidenceLevel `json:"level"`
	Summary           string        `json:"summary"`
}

// CaptivePortalResult checks for HTTP redirection or captive portal interception.
type CaptivePortalResult struct {
	TargetURL       string        `json:"target_url"`
	StatusCode      int           `json:"status_code,omitempty"`
	RedirectURL     string        `json:"redirect_url,omitempty"`
	Detected        bool          `json:"detected"`
	Level           EvidenceLevel `json:"level"`
	Summary         string        `json:"summary"`
	Error           string        `json:"error,omitempty"`
}

// ExposureAssessment summarizes practical privacy exposure and epistemic operator visibility.
type ExposureAssessment struct {
	OverallPosture      string        `json:"overall_posture"` // open_with_metadata_exposure, restricted, intermediary_detected, captive_portal, unknown
	DNSVisibility       string        `json:"dns_visibility"`
	TransportVisibility string        `json:"transport_visibility"`
	IntermediaryStatus  string        `json:"intermediary_status"`
	Summary             string        `json:"summary"`
	Level               EvidenceLevel `json:"level"`
}

// AuditReport is the complete, privacy-sanitizable network transparency assessment.
type AuditReport struct {
	ID                string                `json:"id"`
	Timestamp         time.Time             `json:"timestamp"`
	NetworkLabel      string                `json:"network_label"`
	InterfaceName     string                `json:"interface_name"`
	GatewayIP         string                `json:"gateway_ip,omitempty"`
	RawIdentifiers    bool                  `json:"raw_identifiers"`
	PolicyFingerprint string                `json:"policy_fingerprint"`
	DNS               DNSAuditResult        `json:"dns"`
	Protocols         []ProtocolProbeResult `json:"protocols"`
	TLS               []TLSCertAuditResult  `json:"tls"`
	Proxy             ProxyAuditResult      `json:"proxy"`
	CaptivePortal     CaptivePortalResult   `json:"captive_portal"`
	Exposure          ExposureAssessment    `json:"exposure"`
	Findings          []Finding             `json:"findings"`
}
