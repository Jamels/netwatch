package events

import (
	"fmt"
	"strings"
	"time"

	"github.com/Jamels/netwatch/internal/config"
	"github.com/Jamels/netwatch/internal/network"
)

// Detector implements deterministic, debounced, hysteresis-based network event detection.
type Detector struct {
	sessionID string
	cfg       config.ThresholdsConfig

	initialized bool

	// Prior observed stored identifiers (pseudonymized when raw_identifiers=false)
	lastSSID       string
	lastBSSID      string
	lastInterface  string
	lastGatewayIP  string
	lastGatewayMAC string
	lastPublicIP   string

	// Prior observed live-display identifiers (for transient LiveMessage only)
	lastLiveSSID        string
	lastLiveBSSID       string
	lastLiveAPAlias     string
	lastLiveGatewayIP   string
	lastLiveGatewayMAC  string
	lastLiveRouterAlias string

	// Connectivity outage tracking
	offlineStreak   int
	onlineStreak    int
	outageActive    bool
	outageStartedAt time.Time
	outageElapsedMs int64

	// Weak signal hysteresis tracking
	weakStreak    int
	strongStreak  int
	weakActive    bool
	weakStartedMs int64

	// Elevated latency hysteresis tracking
	highLatStreak    int
	normLatStreak    int
	highLatActive    bool
	highLatStartedMs int64

	// Sustained packet loss rolling window (true = lost, false = ok) over attempted probes only
	lossWindow  []bool
	lossActive  bool
	lossStartedMs int64
	lastLossPct float64

	// DNS failure tracking
	dnsFailStreak    int
	dnsFailureActive bool
	dnsFailStartedMs int64
}

func NewDetector(sessionID string, cfg config.ThresholdsConfig) *Detector {
	return &Detector{
		sessionID: sessionID,
		cfg:       cfg,
	}
}

func (d *Detector) SetSessionID(sessionID string) {
	if d != nil {
		d.sessionID = sessionID
	}
}

// Process evaluates one Sample and returns any newly detected state transitions.
func (d *Detector) Process(s network.Sample) []network.Event {
	return d.ProcessPair(s, s)
}

// ProcessPair evaluates the stored (pseudonymized) and live (local-display) copies of a sample,
// ensuring stored Message/Observation/Explanation use stored identifiers while transient LiveMessage
// reflects real local identifiers for the interactive dashboard.
func (d *Detector) ProcessPair(stored, live network.Sample) []network.Event {
	s := stored
	var out []network.Event

	if s.MissedBefore > 0 {
		out = append(out, network.Event{
			SessionID:   d.sessionID,
			Timestamp:   s.Timestamp,
			ElapsedMs:   s.ElapsedMs,
			Severity:    network.SeverityWarn,
			Type:        "recording_gap",
			Message:     fmt.Sprintf("Sampling gap detected (%d missed interval(s))", s.MissedBefore),
			Observation: fmt.Sprintf("Sampling skipped %d expected interval(s), consistent with CPU throttling or system sleep/wake.", s.MissedBefore),
			MarkerID:    s.MarkerID,
			MarkerLabel: s.MarkerLabel,
		})
	}

	// Interface / Route / Gateway IP & MAC / Potential WAN change detection
	curIface := s.InterfaceName
	curGW := ""
	if s.Perf.GatewayIP.Status.IsAvailable() {
		curGW = s.Perf.GatewayIP.Value
	}
	curGWMAC := ""
	if s.Perf.GatewayMAC.Status.IsAvailable() {
		curGWMAC = s.Perf.GatewayMAC.Value
	}
	curPub := ""
	if s.Perf.PublicIP.Status.IsAvailable() {
		curPub = s.Perf.PublicIP.Value
	}
	curSSID := ""
	if s.Wireless.Associated && s.Wireless.SSID.Status.IsAvailable() {
		curSSID = s.Wireless.SSID.Value
	}
	curBSSID := ""
	if s.Wireless.Associated && s.Wireless.BSSID.Status.IsAvailable() {
		curBSSID = s.Wireless.BSSID.Value
	}

	curLiveSSID := liveValue(live.Wireless.SSID)
	if !live.Wireless.Associated {
		curLiveSSID = ""
	}
	curLiveBSSID := liveValue(live.Wireless.BSSID)
	if !live.Wireless.Associated {
		curLiveBSSID = ""
	}
	curLiveAPAlias := liveValue(live.Wireless.APAlias)
	curLiveGW := liveValue(live.Perf.GatewayIP)
	curLiveGWMAC := liveValue(live.Perf.GatewayMAC)
	curLiveRouterAlias := liveValue(live.Perf.RouterAlias)

	if !d.initialized {
		d.initialized = true
		d.lastInterface = curIface
		d.lastGatewayIP = curGW
		d.lastGatewayMAC = curGWMAC
		d.lastPublicIP = curPub
		d.lastSSID = curSSID
		d.lastBSSID = curBSSID
		d.lastLiveSSID = curLiveSSID
		d.lastLiveBSSID = curLiveBSSID
		d.lastLiveAPAlias = curLiveAPAlias
		d.lastLiveGatewayIP = curLiveGW
		d.lastLiveGatewayMAC = curLiveGWMAC
		d.lastLiveRouterAlias = curLiveRouterAlias
	} else {
		ifaceChanged := curIface != "" && d.lastInterface != "" && curIface != d.lastInterface
		gwIPChanged := curGW != "" && d.lastGatewayIP != "" && curGW != d.lastGatewayIP
		gwMACChanged := curGWMAC != "" && d.lastGatewayMAC != "" && curGWMAC != d.lastGatewayMAC
		pubChanged := curPub != "" && d.lastPublicIP != "" && curPub != d.lastPublicIP

		if ifaceChanged {
			out = append(out, network.Event{
				SessionID:   d.sessionID,
				Timestamp:   s.Timestamp,
				ElapsedMs:   s.ElapsedMs,
				Severity:    network.SeverityInfo,
				Type:        "interface_change",
				Message:     fmt.Sprintf("Active interface changed: %s -> %s", d.lastInterface, curIface),
				Observation: fmt.Sprintf("Default egress interface transitioned from %s to %s.", d.lastInterface, curIface),
				MarkerID:    s.MarkerID,
				MarkerLabel: s.MarkerLabel,
			})
		}
		if gwIPChanged || gwMACChanged || s.Perf.DefaultRouteChanged {
			var msg, liveMsg, obs string
			switch {
			case gwIPChanged:
				msg = fmt.Sprintf("Default gateway changed (%s -> %s)", d.lastGatewayIP, curGW)
				liveMsg = fmt.Sprintf("Default gateway changed (%s -> %s)",
					formatEndpointLabel(d.lastLiveGatewayIP, d.lastLiveRouterAlias),
					formatEndpointLabel(curLiveGW, curLiveRouterAlias))
				obs = fmt.Sprintf("Default gateway IP transitioned from %s to %s on %s.", d.lastGatewayIP, curGW, curIface)
			case gwMACChanged:
				msg = fmt.Sprintf("Default gateway MAC changed on %s (%s -> %s)", curIface, d.lastGatewayMAC, curGWMAC)
				liveMsg = fmt.Sprintf("Default gateway MAC changed on %s (%s -> %s)",
					curIface,
					formatEndpointLabel(d.lastLiveGatewayMAC, d.lastLiveRouterAlias),
					formatEndpointLabel(curLiveGWMAC, curLiveRouterAlias))
				obs = fmt.Sprintf("Next-hop gateway link-layer MAC changed from %s to %s while gateway IP remained %s.", d.lastGatewayMAC, curGWMAC, curGW)
			default:
				msg = "Default route changed"
				liveMsg = fmt.Sprintf("Default route changed (iface=%s gw=%s)", curIface, formatEndpointLabel(curLiveGW, curLiveRouterAlias))
				obs = fmt.Sprintf("Routing path changed on interface %s.", curIface)
			}
			out = append(out, network.Event{
				SessionID:   d.sessionID,
				Timestamp:   s.Timestamp,
				ElapsedMs:   s.ElapsedMs,
				Severity:    network.SeverityWarn,
				Type:        "route_change",
				Message:     msg,
				LiveMessage: liveMsg,
				Observation: obs,
				MarkerID:    s.MarkerID,
				MarkerLabel: s.MarkerLabel,
			})
		}
		if (ifaceChanged && gwIPChanged) || (pubChanged && (ifaceChanged || gwIPChanged)) || pubChanged {
			obs := fmt.Sprintf("Observed egress shift (iface=%s, gateway=%s", curIface, curGW)
			if pubChanged {
				obs += fmt.Sprintf(", public_ip %s -> %s", d.lastPublicIP, curPub)
			}
			obs += ")."
			out = append(out, network.Event{
				SessionID:   d.sessionID,
				Timestamp:   s.Timestamp,
				ElapsedMs:   s.ElapsedMs,
				Severity:    network.SeverityWarn,
				Type:        "wan_failover_candidate",
				Message:     "Potential WAN path or failover change observed",
				Observation: obs,
				Explanation: "A route, interface, or public IP change occurred; this may indicate a WAN failover or DHCP/VPN change, though route changes alone do not confirm multi-WAN failover.",
				MarkerID:    s.MarkerID,
				MarkerLabel: s.MarkerLabel,
			})
		}
		if curIface != "" {
			d.lastInterface = curIface
		}
		if curGW != "" {
			d.lastGatewayIP = curGW
			d.lastLiveGatewayIP = curLiveGW
			d.lastLiveRouterAlias = curLiveRouterAlias
		}
		if curGWMAC != "" {
			d.lastGatewayMAC = curGWMAC
			d.lastLiveGatewayMAC = curLiveGWMAC
			if curLiveRouterAlias != "" {
				d.lastLiveRouterAlias = curLiveRouterAlias
			}
		}
		if curPub != "" {
			d.lastPublicIP = curPub
		}

		// Wireless network (SSID) change detection
		if curSSID != "" {
			if d.lastSSID != "" && curSSID != d.lastSSID {
				out = append(out, network.Event{
					SessionID:   d.sessionID,
					Timestamp:   s.Timestamp,
					ElapsedMs:   s.ElapsedMs,
					Severity:    network.SeverityWarn,
					Type:        "network_change",
					Message:     fmt.Sprintf("Wi-Fi network changed (%s -> %s)", d.lastSSID, curSSID),
					LiveMessage: fmt.Sprintf("Wi-Fi network changed (%s -> %s)", fallbackVal(d.lastLiveSSID, d.lastSSID), fallbackVal(curLiveSSID, curSSID)),
					Observation: fmt.Sprintf("Client SSID transitioned from %s to %s on %s.", d.lastSSID, curSSID, curIface),
					MarkerID:    s.MarkerID,
					MarkerLabel: s.MarkerLabel,
				})
			}
			d.lastSSID = curSSID
			d.lastLiveSSID = curLiveSSID
		}

		// Access point roaming (BSSID) detection
		if curBSSID != "" {
			if d.lastBSSID != "" && curBSSID != d.lastBSSID {
				out = append(out, network.Event{
					SessionID:   d.sessionID,
					Timestamp:   s.Timestamp,
					ElapsedMs:   s.ElapsedMs,
					Severity:    network.SeverityRoam,
					Type:        "ap_roam",
					Message:     fmt.Sprintf("Access point changed (%s -> %s)", d.lastBSSID, curBSSID),
					LiveMessage: fmt.Sprintf("Access point changed (%s -> %s)", formatEndpointLabel(d.lastLiveBSSID, d.lastLiveAPAlias), formatEndpointLabel(curLiveBSSID, curLiveAPAlias)),
					Observation: fmt.Sprintf("Client roamed from %s to %s on %s.", d.lastBSSID, curBSSID, curIface),
					MarkerID:    s.MarkerID,
					MarkerLabel: s.MarkerLabel,
				})
			}
			d.lastBSSID = curBSSID
			d.lastLiveBSSID = curLiveBSSID
			d.lastLiveAPAlias = curLiveAPAlias
		}
	}

	// Connectivity loss / restoration with debounce
	if s.Connectivity == network.ConnOffline {
		d.offlineStreak++
		d.onlineStreak = 0
		if !d.outageActive && d.offlineStreak >= d.cfg.DisconnectSamples {
			d.outageActive = true
			d.outageStartedAt = s.Timestamp
			d.outageElapsedMs = s.ElapsedMs
			out = append(out, network.Event{
				SessionID:   d.sessionID,
				Timestamp:   s.Timestamp,
				ElapsedMs:   s.ElapsedMs,
				Severity:    network.SeverityCrit,
				Type:        "connection_loss",
				Message:     "Connectivity lost",
				Observation: fmt.Sprintf("Consecutive connectivity checks failed (%d samples).", d.offlineStreak),
				Explanation: "Both local gateway reachability and external probes failed or the interface dissociated.",
				MarkerID:    s.MarkerID,
				MarkerLabel: s.MarkerLabel,
			})
		}
	} else if s.Connectivity == network.ConnOnline || s.Connectivity == network.ConnDegraded || s.Connectivity == network.ConnLocalOnly {
		d.onlineStreak++
		d.offlineStreak = 0
		if d.outageActive && d.onlineStreak >= 1 {
			durMs := s.ElapsedMs - d.outageElapsedMs
			if durMs < 0 {
				durMs = s.Timestamp.Sub(d.outageStartedAt).Milliseconds()
			}
			d.outageActive = false
			out = append(out, network.Event{
				SessionID:   d.sessionID,
				Timestamp:   s.Timestamp,
				ElapsedMs:   s.ElapsedMs,
				Severity:    network.SeverityInfo,
				Type:        "connection_restored",
				Message:     fmt.Sprintf("Connectivity restored (outage %.1fs)", float64(durMs)/1000.0),
				Observation: fmt.Sprintf("Network reachability resumed after %d ms offline.", durMs),
				MarkerID:    s.MarkerID,
				MarkerLabel: s.MarkerLabel,
				DurationMs:  durMs,
			})
		}
	}

	// Weak signal hysteresis
	if s.Wireless.RSSI.Status.IsAvailable() {
		rssi := s.Wireless.RSSI.Value
		if rssi <= d.cfg.WeakSignalDBm {
			d.weakStreak++
			d.strongStreak = 0
			if !d.weakActive && d.weakStreak >= d.cfg.WeakSignalSamples {
				d.weakActive = true
				d.weakStartedMs = s.ElapsedMs
				out = append(out, network.Event{
					SessionID:   d.sessionID,
					Timestamp:   s.Timestamp,
					ElapsedMs:   s.ElapsedMs,
					Severity:    network.SeverityWarn,
					Type:        "weak_signal_start",
					Message:     fmt.Sprintf("Weak wireless signal (%d dBm <= %d dBm)", rssi, d.cfg.WeakSignalDBm),
					Observation: fmt.Sprintf("RSSI remained at or below %d dBm for %d consecutive samples (current: %d dBm).", d.cfg.WeakSignalDBm, d.weakStreak, rssi),
					Explanation: "Client attenuation, distance, or physical obstructions may be reducing RF margin.",
					MarkerID:    s.MarkerID,
					MarkerLabel: s.MarkerLabel,
				})
			}
		} else if rssi >= d.cfg.WeakSignalClearDBm {
			d.strongStreak++
			d.weakStreak = 0
			if d.weakActive && d.strongStreak >= d.cfg.WeakSignalSamples {
				durMs := maxInt64(0, s.ElapsedMs-d.weakStartedMs)
				d.weakActive = false
				out = append(out, network.Event{
					SessionID:   d.sessionID,
					Timestamp:   s.Timestamp,
					ElapsedMs:   s.ElapsedMs,
					Severity:    network.SeverityInfo,
					Type:        "weak_signal_end",
					Message:     fmt.Sprintf("Signal recovered (%d dBm)", rssi),
					Observation: fmt.Sprintf("RSSI returned above %d dBm clear threshold after %d ms.", d.cfg.WeakSignalClearDBm, durMs),
					MarkerID:    s.MarkerID,
					MarkerLabel: s.MarkerLabel,
					DurationMs:  durMs,
				})
			}
		}
	}

	// Elevated latency hysteresis (gateway or external)
	gwHigh := s.Perf.GatewayRTT.Status.IsAvailable() && s.Perf.GatewayRTT.Value >= d.cfg.HighLatencyGWMs
	extHigh := s.Perf.ExternalRTT.Status.IsAvailable() && s.Perf.ExternalRTT.Value >= d.cfg.HighLatencyExtMs
	gwClear := !s.Perf.GatewayRTT.Status.IsAvailable() || s.Perf.GatewayRTT.Value <= d.cfg.HighLatencyGWClearMs
	extClear := !s.Perf.ExternalRTT.Status.IsAvailable() || s.Perf.ExternalRTT.Value <= d.cfg.HighLatencyExtClearMs

	if gwHigh || extHigh {
		d.highLatStreak++
		d.normLatStreak = 0
		if !d.highLatActive && d.highLatStreak >= d.cfg.HighLatencySamples {
			d.highLatActive = true
			d.highLatStartedMs = s.ElapsedMs
			obs := buildLatencyObservation(s)
			expl := buildLatencyExplanation(s, gwHigh, extHigh)
			out = append(out, network.Event{
				SessionID:   d.sessionID,
				Timestamp:   s.Timestamp,
				ElapsedMs:   s.ElapsedMs,
				Severity:    network.SeverityWarn,
				Type:        "high_latency_start",
				Message:     "Elevated latency detected",
				Observation: obs,
				Explanation: expl,
				MarkerID:    s.MarkerID,
				MarkerLabel: s.MarkerLabel,
			})
		}
	} else if gwClear && extClear && (s.Perf.GatewayRTT.Status.IsAvailable() || s.Perf.ExternalRTT.Status.IsAvailable()) {
		d.normLatStreak++
		d.highLatStreak = 0
		if d.highLatActive && d.normLatStreak >= d.cfg.HighLatencySamples {
			durMs := maxInt64(0, s.ElapsedMs-d.highLatStartedMs)
			d.highLatActive = false
			out = append(out, network.Event{
				SessionID:   d.sessionID,
				Timestamp:   s.Timestamp,
				ElapsedMs:   s.ElapsedMs,
				Severity:    network.SeverityInfo,
				Type:        "high_latency_end",
				Message:     "Latency returned to normal range",
				Observation: fmt.Sprintf("Gateway and external RTT returned below hysteresis clear thresholds after %d ms.", durMs),
				MarkerID:    s.MarkerID,
				MarkerLabel: s.MarkerLabel,
				DurationMs:  durMs,
			})
		}
	}

	// Sustained packet loss over attempted probes only (prefer external probe, fall back to gateway probe)
	probeForLoss := s.Perf.ExternalRTT
	if !probeForLoss.Status.IsAvailable() && !probeForLoss.Status.IsAttemptedFailure() {
		probeForLoss = s.Perf.GatewayRTT
	}
	if probeForLoss.Status.IsAvailable() || probeForLoss.Status.IsAttemptedFailure() {
		lost := probeForLoss.Status.IsAttemptedFailure()
		d.lossWindow = append(d.lossWindow, lost)
		if len(d.lossWindow) > d.cfg.PacketLossWindow {
			d.lossWindow = d.lossWindow[len(d.lossWindow)-d.cfg.PacketLossWindow:]
		}
		if len(d.lossWindow) >= minInt(5, d.cfg.PacketLossWindow) {
			lostCount := 0
			for _, v := range d.lossWindow {
				if v {
					lostCount++
				}
			}
			lossPct := 100.0 * float64(lostCount) / float64(len(d.lossWindow))
			d.lastLossPct = lossPct
			if !d.lossActive && lossPct >= d.cfg.PacketLossWarnPct && lostCount >= 2 {
				d.lossActive = true
				d.lossStartedMs = s.ElapsedMs
				out = append(out, network.Event{
					SessionID:   d.sessionID,
					Timestamp:   s.Timestamp,
					ElapsedMs:   s.ElapsedMs,
					Severity:    network.SeverityWarn,
					Type:        "packet_loss_start",
					Message:     fmt.Sprintf("Sustained packet loss (%.1f%% over last %d probes)", lossPct, len(d.lossWindow)),
					Observation: fmt.Sprintf("%d of %d attempted probes failed or timed out.", lostCount, len(d.lossWindow)),
					MarkerID:    s.MarkerID,
					MarkerLabel: s.MarkerLabel,
				})
			} else if d.lossActive && lossPct <= d.cfg.PacketLossClearPct {
				durMs := maxInt64(0, s.ElapsedMs-d.lossStartedMs)
				d.lossActive = false
				out = append(out, network.Event{
					SessionID:   d.sessionID,
					Timestamp:   s.Timestamp,
					ElapsedMs:   s.ElapsedMs,
					Severity:    network.SeverityInfo,
					Type:        "packet_loss_end",
					Message:     "Packet loss subsided",
					Observation: fmt.Sprintf("Rolling packet loss dropped to %.1f%% after %d ms.", lossPct, durMs),
					MarkerID:    s.MarkerID,
					MarkerLabel: s.MarkerLabel,
					DurationMs:  durMs,
				})
			}
		}
	}

	// DNS resolution failure tracking
	if s.Perf.DNSRTT.Status.IsAttemptedFailure() {
		d.dnsFailStreak++
		if !d.dnsFailureActive && d.dnsFailStreak >= d.cfg.DNSFailureSamples {
			d.dnsFailureActive = true
			d.dnsFailStartedMs = s.ElapsedMs
			out = append(out, network.Event{
				SessionID:   d.sessionID,
				Timestamp:   s.Timestamp,
				ElapsedMs:   s.ElapsedMs,
				Severity:    network.SeverityWarn,
				Type:        "dns_failure_start",
				Message:     "DNS resolution failures detected",
				Observation: fmt.Sprintf("DNS lookups failed for %d consecutive probes (%s).", d.dnsFailStreak, s.Perf.DNSRTT.Reason),
				Explanation: "Configured DNS resolver may be unreachable, overloaded, or blocked.",
				MarkerID:    s.MarkerID,
				MarkerLabel: s.MarkerLabel,
			})
		}
	} else if s.Perf.DNSRTT.Status.IsAvailable() {
		d.dnsFailStreak = 0
		if d.dnsFailureActive {
			durMs := maxInt64(0, s.ElapsedMs-d.dnsFailStartedMs)
			d.dnsFailureActive = false
			out = append(out, network.Event{
				SessionID:   d.sessionID,
				Timestamp:   s.Timestamp,
				ElapsedMs:   s.ElapsedMs,
				Severity:    network.SeverityInfo,
				Type:        "dns_failure_end",
				Message:     fmt.Sprintf("DNS resolution recovered (%.1f ms)", s.Perf.DNSRTT.Value),
				Observation: fmt.Sprintf("DNS lookups succeeded again after %d ms.", durMs),
				MarkerID:    s.MarkerID,
				MarkerLabel: s.MarkerLabel,
				DurationMs:  durMs,
			})
		}
	}

	return out
}

func buildLatencyObservation(s network.Sample) string {
	var parts []string
	if s.Perf.GatewayRTT.Status.IsAvailable() {
		parts = append(parts, fmt.Sprintf("gateway RTT=%.1f ms", s.Perf.GatewayRTT.Value))
	}
	if s.Perf.ExternalRTT.Status.IsAvailable() {
		parts = append(parts, fmt.Sprintf("external RTT=%.1f ms", s.Perf.ExternalRTT.Value))
	}
	if s.Wireless.RSSI.Status.IsAvailable() {
		parts = append(parts, fmt.Sprintf("RSSI=%d dBm", s.Wireless.RSSI.Value))
	}
	if len(parts) == 0 {
		return "Latency threshold exceeded."
	}
	res := "Measured " + parts[0]
	for i := 1; i < len(parts); i++ {
		res += ", " + parts[i]
	}
	return res + "."
}

func buildLatencyExplanation(s network.Sample, gwHigh, extHigh bool) string {
	if gwHigh && s.Wireless.RSSI.Status.IsAvailable() && s.Wireless.RSSI.Value <= -70 {
		return "Gateway latency rose alongside weak wireless signal; local Wi-Fi link degradation may be contributing."
	}
	if gwHigh {
		return "Local gateway latency increased; local link congestion, Wi-Fi interference, or router load may be a factor."
	}
	if extHigh && s.Perf.GatewayRTT.Status.IsAvailable() && s.Perf.GatewayRTT.Value < 15 {
		return "External latency increased while local gateway latency remained low, suggesting an upstream ISP or transit delay."
	}
	return "Latency rose above configured thresholds; cause cannot be isolated from a single endpoint probe."
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func liveValue(m network.StringMetric) string {
	if !m.Status.IsAvailable() {
		return ""
	}
	return strings.TrimSpace(m.Value)
}

func fallbackVal(v, fb string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fb
}

func formatEndpointLabel(val, alias string) string {
	if alias != "" && val != "" {
		return fmt.Sprintf("%s [%s]", alias, val)
	}
	if alias != "" {
		return alias
	}
	if val != "" {
		return val
	}
	return "unknown"
}
