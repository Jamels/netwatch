package statistics

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/Jamels/netwatch/internal/network"
)

// NumericStats captures descriptive statistics over valid (StatusOK) samples.
type NumericStats struct {
	Count                 int     `json:"count"`
	TotalSamples          int     `json:"total_samples"`
	AvailablePct          float64 `json:"available_pct"`
	Mean                  float64 `json:"mean"`
	Median                float64 `json:"median"`
	Min                   float64 `json:"min"`
	Max                   float64 `json:"max"`
	P95                   float64 `json:"p95"`
	StdDev                float64 `json:"stddev"`
	MeanAbsDiff           float64 `json:"mean_abs_diff"` // Average |x[i]-x[i-1]|; NOT RFC 3550 RTP jitter
	UnavailableCount      int     `json:"unavailable_count"`
	UnsupportedCount      int     `json:"unsupported_count"`
	PermissionDeniedCount int     `json:"permission_denied_count"`
	TimeoutCount          int     `json:"timeout_count"`
	ErrorCount            int     `json:"error_count"`
}

// LossStats computes packet loss strictly over attempted probes (excluding unsupported/unavailable/denied).
type LossStats struct {
	Attempted int     `json:"attempted"`
	Lost      int     `json:"lost"`
	Skipped   int     `json:"skipped"`
	HasData   bool    `json:"has_data"`
	LossPct   float64 `json:"loss_pct"`
}

// LocationStats aggregates all visits to the same location label.
type LocationStats struct {
	Label        string       `json:"label"`
	VisitCount   int          `json:"visit_count"`
	SampleCount  int          `json:"sample_count"`
	DurationMs   int64        `json:"duration_ms"`
	RSSI         NumericStats `json:"rssi"`
	SNR          NumericStats `json:"snr"`
	GatewayRTT   NumericStats `json:"gateway_rtt"`
	ExternalRTT  NumericStats `json:"external_rtt"`
	DNSRTT       NumericStats `json:"dns_rtt"`
	GatewayLoss  LossStats    `json:"gateway_loss"`
	ExternalLoss LossStats    `json:"external_loss"`
	DistinctAPs  []string     `json:"distinct_aps,omitempty"`
	HealthStatus string       `json:"health_status,omitempty"`
	HealthNotes  []string     `json:"health_notes,omitempty"`
}

// VisitStats preserves metrics for an individual visit interval.
type VisitStats struct {
	MarkerID       int64        `json:"marker_id"`
	Label          string       `json:"label"`
	VisitIndex     int          `json:"visit_index"`
	ElapsedStartMs int64        `json:"elapsed_start_ms"`
	ElapsedEndMs   int64        `json:"elapsed_end_ms"`
	DurationMs     int64        `json:"duration_ms"`
	SampleCount    int          `json:"sample_count"`
	RSSI           NumericStats `json:"rssi"`
	GatewayRTT     NumericStats `json:"gateway_rtt"`
	ExternalRTT    NumericStats `json:"external_rtt"`
	ExternalLoss   LossStats    `json:"external_loss"`
}

// SessionSummary aggregates complete session telemetry, events, locations, and deterministic findings.
type SessionSummary struct {
	Session               network.Session      `json:"session"`
	SampleCount           int                  `json:"sample_count"`
	DurationMs            int64                `json:"duration_ms"`
	MissedTicks           int64                `json:"missed_ticks"`
	RecordingGapCount     int                  `json:"recording_gap_count"`
	DisconnectionCount    int                  `json:"disconnection_count"`
	TotalDisconnectionMs  int64                `json:"total_disconnection_ms"`
	RoamCount             int                  `json:"roam_count"`
	NetworkChangeCount    int                  `json:"network_change_count"`
	GatewayChangeCount    int                  `json:"gateway_change_count"`
	APSequence            []string             `json:"ap_sequence,omitempty"`
	ObservedSSIDs         []string             `json:"observed_ssids,omitempty"`
	ObservedSecurity      []string             `json:"observed_security,omitempty"`
	ObservedAPVendors     []string             `json:"observed_ap_vendors,omitempty"`
	ObservedGateways      []string             `json:"observed_gateways,omitempty"`
	ObservedRouters       []string             `json:"observed_routers,omitempty"`
	MaxNearbyAPs          int                  `json:"max_nearby_aps,omitempty"`
	CongestionSummary     string               `json:"congestion_summary,omitempty"`
	RSSI                  NumericStats         `json:"rssi"`
	SNR                   NumericStats         `json:"snr"`
	NoiseFloor            NumericStats         `json:"noise_floor"`
	TxRateMbps            NumericStats         `json:"tx_rate_mbps"`
	GatewayRTT            NumericStats         `json:"gateway_rtt"`
	ExternalRTT           NumericStats         `json:"external_rtt"`
	DNSRTT                NumericStats         `json:"dns_rtt"`
	GatewayLoss           LossStats            `json:"gateway_loss"`
	ExternalLoss          LossStats            `json:"external_loss"`
	SignalDist            SignalDistribution   `json:"signal_distribution"`
	SignalBuckets         []SignalBucketStats  `json:"signal_buckets,omitempty"`
	Correlations          []CorrelationMetric  `json:"correlations,omitempty"`
	Locations             []LocationStats      `json:"locations,omitempty"`
	Visits                []VisitStats         `json:"visits,omitempty"`
	Observations          []string             `json:"observations"`
	PotentialExplanations []string             `json:"potential_explanations"`
	Limitations           []string             `json:"limitations"`
}

// LocationComparison contrasts a location present in both sessions.
type LocationComparison struct {
	Label               string   `json:"label"`
	SamplesA            int      `json:"samples_a"`
	SamplesB            int      `json:"samples_b"`
	AvgRSSIA            *float64 `json:"avg_rssi_a,omitempty"`
	AvgRSSIB            *float64 `json:"avg_rssi_b,omitempty"`
	RSSIDeltaDBm        *float64 `json:"rssi_delta_dbm,omitempty"`
	ExtP95A             *float64 `json:"ext_p95_a,omitempty"`
	ExtP95B             *float64 `json:"ext_p95_b,omitempty"`
	ExtP95DeltaMs       *float64 `json:"ext_p95_delta_ms,omitempty"`
	ExtLossA            *float64 `json:"ext_loss_a,omitempty"`
	ExtLossB            *float64 `json:"ext_loss_b,omitempty"`
	ExtLossDeltaPct     *float64 `json:"ext_loss_delta_pct,omitempty"`
}

// ComparisonResult compares two recorded NetWatch sessions.
type ComparisonResult struct {
	SessionA             network.Session      `json:"session_a"`
	SessionB             network.Session      `json:"session_b"`
	SummaryA             SessionSummary       `json:"summary_a"`
	SummaryB             SessionSummary       `json:"summary_b"`
	RSSIDeltaDBm         *float64             `json:"rssi_delta_dbm,omitempty"`
	GatewayP95DeltaMs    *float64             `json:"gateway_p95_delta_ms,omitempty"`
	ExternalP95DeltaMs   *float64             `json:"external_p95_delta_ms,omitempty"`
	ExternalLossDeltaPct *float64             `json:"external_loss_delta_pct,omitempty"`
	SharedLocations      []LocationComparison `json:"shared_locations,omitempty"`
	Warnings             []string             `json:"warnings,omitempty"`
}

// Summarize computes comprehensive statistics, per-location/visit aggregations, and deterministic findings.
func Summarize(data network.SessionData) SessionSummary {
	sum := SessionSummary{
		Session:     data.Session,
		SampleCount: len(data.Samples),
		DurationMs:  data.Session.DurationMs,
		MissedTicks: data.Session.MissedTicks,
	}
	if sum.DurationMs == 0 && len(data.Samples) > 1 {
		sum.DurationMs = data.Samples[len(data.Samples)-1].ElapsedMs - data.Samples[0].ElapsedMs
	}

	sum.RSSI = calcIntStats(data.Samples, func(s network.Sample) network.IntMetric { return s.Wireless.RSSI })
	sum.SNR = calcIntStats(data.Samples, func(s network.Sample) network.IntMetric { return s.Wireless.SNR })
	sum.NoiseFloor = calcIntStats(data.Samples, func(s network.Sample) network.IntMetric { return s.Wireless.NoiseFloor })
	sum.TxRateMbps = calcFloatStats(data.Samples, func(s network.Sample) network.FloatMetric { return s.Wireless.TxRateMbps })
	sum.GatewayRTT = calcFloatStats(data.Samples, func(s network.Sample) network.FloatMetric { return s.Perf.GatewayRTT })
	sum.ExternalRTT = calcFloatStats(data.Samples, func(s network.Sample) network.FloatMetric { return s.Perf.ExternalRTT })
	sum.DNSRTT = calcFloatStats(data.Samples, func(s network.Sample) network.FloatMetric { return s.Perf.DNSRTT })
	sum.GatewayLoss = calcLossStats(data.Samples, func(s network.Sample) network.FloatMetric { return s.Perf.GatewayRTT })
	sum.ExternalLoss = calcLossStats(data.Samples, func(s network.Sample) network.FloatMetric { return s.Perf.ExternalRTT })

	// Track AP sequence and deduplicated observed network/device metadata
	lastAP := ""
	seenSSIDs := make(map[string]struct{})
	seenSecurity := make(map[string]struct{})
	seenAPVendors := make(map[string]struct{})
	seenGateways := make(map[string]struct{})
	seenRouters := make(map[string]struct{})
	for _, s := range data.Samples {
		if s.Wireless.BSSID.Status.IsAvailable() && s.Wireless.BSSID.Value != "" {
			ap := s.Wireless.BSSID.Value
			if ap != lastAP {
				sum.APSequence = append(sum.APSequence, ap)
				lastAP = ap
			}
		}
		if s.Wireless.SSID.Status.IsAvailable() {
			appendUniqueObserved(&sum.ObservedSSIDs, seenSSIDs, s.Wireless.SSID.Value, false)
		}
		if s.Wireless.Security.Status.IsAvailable() {
			appendUniqueObserved(&sum.ObservedSecurity, seenSecurity, s.Wireless.Security.Value, true)
		}
		if s.Wireless.BSSIDVendor.Status.IsAvailable() {
			appendUniqueObserved(&sum.ObservedAPVendors, seenAPVendors, s.Wireless.BSSIDVendor.Value, true)
		}
		if s.Perf.GatewayIP.Status.IsAvailable() {
			appendUniqueObserved(&sum.ObservedGateways, seenGateways, s.Perf.GatewayIP.Value, false)
		}
		if routerDesc := formatObservedRouter(s.Perf); routerDesc != "" {
			appendUniqueObserved(&sum.ObservedRouters, seenRouters, routerDesc, false)
		}
		if s.Wireless.NearbyAPCount.Status.IsAvailable() && s.Wireless.NearbyAPCount.Value > sum.MaxNearbyAPs {
			sum.MaxNearbyAPs = s.Wireless.NearbyAPCount.Value
		}
		if s.Wireless.ChannelCongestion.Status.IsAvailable() && s.Wireless.ChannelCongestion.Value != "" {
			sum.CongestionSummary = s.Wireless.ChannelCongestion.Value
		}
		if s.MissedBefore > 0 {
			sum.MissedTicks += int64(s.MissedBefore)
		}
	}
	// Avoid double counting MissedTicks if Session already stored sum
	if data.Session.MissedTicks > 0 {
		sum.MissedTicks = data.Session.MissedTicks
	}

	// Count event summaries
	var openLossElapsed *int64
	for _, ev := range data.Events {
		switch ev.Type {
		case "ap_roam":
			sum.RoamCount++
		case "network_change":
			sum.NetworkChangeCount++
		case "route_change":
			sum.GatewayChangeCount++
		case "recording_gap":
			sum.RecordingGapCount++
		case "connection_loss":
			sum.DisconnectionCount++
			t := ev.ElapsedMs
			openLossElapsed = &t
		case "connection_restored":
			if ev.DurationMs > 0 {
				sum.TotalDisconnectionMs += ev.DurationMs
			} else if openLossElapsed != nil {
				sum.TotalDisconnectionMs += maxInt64(0, ev.ElapsedMs-*openLossElapsed)
			}
			openLossElapsed = nil
		}
	}
	if openLossElapsed != nil && sum.DurationMs > *openLossElapsed {
		sum.TotalDisconnectionMs += sum.DurationMs - *openLossElapsed
	}

	// Aggregate per-visit, per-location, distribution, and correlation statistics
	sum.SignalDist = computeSignalDistribution(data.Samples)
	sum.SignalBuckets = computeSignalBuckets(data.Samples)
	sum.Correlations = computeCorrelations(data.Samples)
	sum.Visits = computeVisits(data)
	sum.Locations = computeLocations(data)

	sum.Observations, sum.PotentialExplanations, sum.Limitations = buildFindings(data, sum)
	return sum
}

func appendUniqueObserved(dst *[]string, seen map[string]struct{}, raw string, skipUnknown bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return
	}
	if skipUnknown && strings.EqualFold(v, "Unknown") {
		return
	}
	if _, ok := seen[v]; ok {
		return
	}
	seen[v] = struct{}{}
	*dst = append(*dst, v)
}

func formatObservedRouter(perf network.PerfMetrics) string {
	rv := strings.TrimSpace(perf.RouterVendor.Value)
	rvOK := perf.RouterVendor.Status.IsAvailable() && rv != "" && !strings.EqualFold(rv, "Unknown")
	rm := strings.TrimSpace(perf.RouterModel.Value)
	rmOK := perf.RouterModel.Status.IsAvailable() && rm != "" && !strings.EqualFold(rm, "Unknown")
	if !rvOK && !rmOK {
		return ""
	}
	var label, src string
	switch {
	case rvOK && rmOK:
		label = rv + " / " + rm
		rvSrc := strings.TrimSpace(perf.RouterVendor.Source)
		rmSrc := strings.TrimSpace(perf.RouterModel.Source)
		switch {
		case rvSrc == rmSrc:
			src = rvSrc
		case rvSrc != "" && rmSrc != "":
			src = rvSrc + "+" + rmSrc
		case rvSrc != "":
			src = rvSrc
		default:
			src = rmSrc
		}
	case rvOK:
		label = rv
		src = strings.TrimSpace(perf.RouterVendor.Source)
	default:
		label = rm
		src = strings.TrimSpace(perf.RouterModel.Source)
	}
	if src != "" {
		return fmt.Sprintf("%s [%s]", label, src)
	}
	return label
}

func computeVisits(data network.SessionData) []VisitStats {
	byMarker := map[int64][]network.Sample{}
	for _, s := range data.Samples {
		if s.MarkerID > 0 {
			byMarker[s.MarkerID] = append(byMarker[s.MarkerID], s)
		}
	}
	var visits []VisitStats
	for _, m := range data.Markers {
		if m.Removed {
			continue
		}
		smps := byMarker[m.ID]
		endMs := m.ElapsedStartMs
		if m.ElapsedEndMs != nil {
			endMs = *m.ElapsedEndMs
		} else if len(smps) > 0 {
			endMs = smps[len(smps)-1].ElapsedMs
		} else if data.Session.DurationMs > endMs {
			endMs = data.Session.DurationMs
		}
		visits = append(visits, VisitStats{
			MarkerID:       m.ID,
			Label:          m.Label,
			VisitIndex:     m.VisitIndex,
			ElapsedStartMs: m.ElapsedStartMs,
			ElapsedEndMs:   endMs,
			DurationMs:     maxInt64(0, endMs-m.ElapsedStartMs),
			SampleCount:    len(smps),
			RSSI:           calcIntStats(smps, func(s network.Sample) network.IntMetric { return s.Wireless.RSSI }),
			GatewayRTT:     calcFloatStats(smps, func(s network.Sample) network.FloatMetric { return s.Perf.GatewayRTT }),
			ExternalRTT:    calcFloatStats(smps, func(s network.Sample) network.FloatMetric { return s.Perf.ExternalRTT }),
			ExternalLoss:   calcLossStats(smps, func(s network.Sample) network.FloatMetric { return s.Perf.ExternalRTT }),
		})
	}
	return visits
}

func computeLocations(data network.SessionData) []LocationStats {
	order := []string{}
	samplesByLabel := map[string][]network.Sample{}
	visitCountByLabel := map[string]int{}
	durationByLabel := map[string]int64{}

	for _, m := range data.Markers {
		if m.Removed || strings.TrimSpace(m.Label) == "" {
			continue
		}
		if _, exists := samplesByLabel[m.Label]; !exists {
			order = append(order, m.Label)
			samplesByLabel[m.Label] = nil
		}
		visitCountByLabel[m.Label]++
		if m.ElapsedEndMs != nil {
			durationByLabel[m.Label] += maxInt64(0, *m.ElapsedEndMs-m.ElapsedStartMs)
		}
	}

	for _, s := range data.Samples {
		lbl := strings.TrimSpace(s.MarkerLabel)
		if lbl == "" {
			continue
		}
		if _, exists := samplesByLabel[lbl]; !exists {
			order = append(order, lbl)
		}
		samplesByLabel[lbl] = append(samplesByLabel[lbl], s)
	}

	out := make([]LocationStats, 0, len(order))
	for _, lbl := range order {
		smps := samplesByLabel[lbl]
		dur := durationByLabel[lbl]
		if dur == 0 && len(smps) > 1 {
			dur = smps[len(smps)-1].ElapsedMs - smps[0].ElapsedMs
		}
		apSet := map[string]bool{}
		var aps []string
		for _, s := range smps {
			if s.Wireless.BSSID.Status.IsAvailable() && s.Wireless.BSSID.Value != "" && !apSet[s.Wireless.BSSID.Value] {
				apSet[s.Wireless.BSSID.Value] = true
				aps = append(aps, s.Wireless.BSSID.Value)
			}
		}
		vc := visitCountByLabel[lbl]
		if vc == 0 && len(smps) > 0 {
			vc = 1
		}
		loc := LocationStats{
			Label:        lbl,
			VisitCount:   vc,
			SampleCount:  len(smps),
			DurationMs:   dur,
			RSSI:         calcIntStats(smps, func(s network.Sample) network.IntMetric { return s.Wireless.RSSI }),
			SNR:          calcIntStats(smps, func(s network.Sample) network.IntMetric { return s.Wireless.SNR }),
			GatewayRTT:   calcFloatStats(smps, func(s network.Sample) network.FloatMetric { return s.Perf.GatewayRTT }),
			ExternalRTT:  calcFloatStats(smps, func(s network.Sample) network.FloatMetric { return s.Perf.ExternalRTT }),
			DNSRTT:       calcFloatStats(smps, func(s network.Sample) network.FloatMetric { return s.Perf.DNSRTT }),
			GatewayLoss:  calcLossStats(smps, func(s network.Sample) network.FloatMetric { return s.Perf.GatewayRTT }),
			ExternalLoss: calcLossStats(smps, func(s network.Sample) network.FloatMetric { return s.Perf.ExternalRTT }),
			DistinctAPs:  aps,
		}
		loc.HealthStatus, loc.HealthNotes = classifyLocationHealth(loc)
		out = append(out, loc)
	}
	return out
}

func buildFindings(data network.SessionData, sum SessionSummary) (observations, explanations, limitations []string) {
	if sum.SampleCount == 0 {
		observations = append(observations, "No samples were recorded in this session.")
	} else {
		if sum.RSSI.Count > 0 {
			observations = append(observations, fmt.Sprintf("Wireless RSSI averaged %.1f dBm (min %.0f dBm, max %.0f dBm, availability %.1f%%).",
				sum.RSSI.Mean, sum.RSSI.Min, sum.RSSI.Max, sum.RSSI.AvailablePct))
		} else {
			observations = append(observations, "No wireless RF signal measurements were available for this session.")
		}
		if sum.GatewayRTT.Count > 0 {
			observations = append(observations, fmt.Sprintf("Gateway latency averaged %.1f ms (P95 %.1f ms, variation %.1f ms).",
				sum.GatewayRTT.Mean, sum.GatewayRTT.P95, sum.GatewayRTT.MeanAbsDiff))
		}
		if sum.ExternalRTT.Count > 0 {
			observations = append(observations, fmt.Sprintf("External probe latency averaged %.1f ms (P95 %.1f ms, variation %.1f ms).",
				sum.ExternalRTT.Mean, sum.ExternalRTT.P95, sum.ExternalRTT.MeanAbsDiff))
		}
		if sum.ExternalLoss.HasData {
			observations = append(observations, fmt.Sprintf("External probe loss was %.1f%% (%d lost of %d attempted probes).",
				sum.ExternalLoss.LossPct, sum.ExternalLoss.Lost, sum.ExternalLoss.Attempted))
		} else if sum.GatewayLoss.HasData {
			observations = append(observations, fmt.Sprintf("Gateway probe loss was %.1f%% (%d lost of %d attempted probes).",
				sum.GatewayLoss.LossPct, sum.GatewayLoss.Lost, sum.GatewayLoss.Attempted))
		}
		if sum.RoamCount > 0 {
			distinctAPs := map[string]bool{}
			for _, ap := range sum.APSequence {
				distinctAPs[ap] = true
			}
			observations = append(observations, fmt.Sprintf("%d access point change(s) were observed across %d distinct AP identifier(s).",
				sum.RoamCount, len(distinctAPs)))
		}
		if sum.DisconnectionCount > 0 {
			observations = append(observations, fmt.Sprintf("%d connectivity outage(s) occurred with %.1fs total disconnection time.",
				sum.DisconnectionCount, float64(sum.TotalDisconnectionMs)/1000.0))
		}

		// Highlight weakest and strongest marked locations when multiple exist
		if len(sum.Locations) >= 2 {
			var weakest, strongest *LocationStats
			for i := range sum.Locations {
				loc := &sum.Locations[i]
				if loc.RSSI.Count == 0 {
					continue
				}
				if weakest == nil || loc.RSSI.Mean < weakest.RSSI.Mean {
					weakest = loc
				}
				if strongest == nil || loc.RSSI.Mean > strongest.RSSI.Mean {
					strongest = loc
				}
			}
			if weakest != nil && strongest != nil && weakest.Label != strongest.Label {
				observations = append(observations, fmt.Sprintf("%s recorded the weakest average wireless signal (%.1f dBm) vs %s (%.1f dBm).",
					weakest.Label, weakest.RSSI.Mean, strongest.Label, strongest.RSSI.Mean))
			}

			var worstLat *LocationStats
			for i := range sum.Locations {
				loc := &sum.Locations[i]
				if loc.ExternalRTT.Count == 0 {
					continue
				}
				if worstLat == nil || loc.ExternalRTT.P95 > worstLat.ExternalRTT.P95 {
					worstLat = loc
				}
			}
			if worstLat != nil {
				observations = append(observations, fmt.Sprintf("%s experienced the highest external P95 latency (%.1f ms).",
					worstLat.Label, worstLat.ExternalRTT.P95))
			}
		}
	}

	// Carefully hedged potential explanations
	weakPeriods := false
	gwSpike := false
	extSpike := false
	dnsFails := false
	for _, ev := range data.Events {
		switch ev.Type {
		case "weak_signal_start":
			weakPeriods = true
		case "dns_failure_start":
			dnsFails = true
		}
	}
	if sum.GatewayRTT.P95 >= 30 {
		gwSpike = true
	}
	if sum.ExternalRTT.P95 >= 100 {
		extSpike = true
	}

	if weakPeriods && gwSpike {
		explanations = append(explanations, "Gateway latency increased during weak-signal periods; local wireless attenuation, interference, or low PHY rate may have degraded local hop performance.")
	} else if weakPeriods {
		explanations = append(explanations, "Weak RSSI periods indicate reduced wireless link margin, potentially caused by distance, structural obstacles, or delayed roaming.")
	}
	if extSpike && !gwSpike && sum.GatewayRTT.Count > 0 {
		explanations = append(explanations, "External latency spiked while gateway latency stayed low (P95 <= 30 ms), which is consistent with upstream ISP, routing, or target-side delay rather than the local link.")
	}
	if sum.ExternalLoss.HasData && sum.ExternalLoss.LossPct >= 5 && sum.GatewayLoss.HasData && sum.GatewayLoss.LossPct < 1 {
		explanations = append(explanations, "Packet loss occurred primarily on external probes while the local gateway remained reachable, suggesting packet drops beyond the local gateway.")
	} else if sum.GatewayLoss.HasData && sum.GatewayLoss.LossPct >= 5 {
		explanations = append(explanations, "Local gateway probe loss occurred, indicating instability on the first-hop link or gateway.")
	}
	if dnsFails {
		explanations = append(explanations, "DNS failures occurred; this may reflect unreachable/overloaded resolvers or transient upstream drops.")
	}
	if len(explanations) == 0 && sum.SampleCount > 0 {
		explanations = append(explanations, "No major RF, latency, or loss anomalies crossed alert thresholds during the recorded window.")
	}

	// Explicit limitations
	limitations = append(limitations, "Measurements represent this single client device, its active interface, selected probe targets, and the recorded time window.")
	if data.Session.IsDemo {
		limitations = append(limitations, "SYNTHETIC DEMO SESSION: values were generated by NetWatch demo mode and do not reflect real hardware or live network conditions.")
	}
	if !data.Session.RawIdentifiers {
		limitations = append(limitations, "Privacy mode active: SSIDs, BSSIDs, and IP addresses were pseudonymized before persistence (e.g., AP-01, NET-01, GW-01); pseudonyms are session-local and cannot be matched 1:1 across separate sessions.")
	}
	if len(sum.Locations) > 0 {
		limitations = append(limitations, "User-entered location labels are stored verbatim and may identify spaces or rooms even when network identifiers are pseudonymized.")
	}
	if sum.NoiseFloor.Count == 0 && sum.RSSI.Count > 0 {
		limitations = append(limitations, "Noise floor and SNR were unsupported or omitted by the wireless driver/adapter during this recording.")
	}
	if data.Config.ProbeMode == "tcp" {
		limitations = append(limitations, "Latency was measured via TCP connect handshakes rather than ICMP echo probes.")
	}
	limitations = append(limitations, "Negotiated 802.11 TX/RX link rates measure physical-layer modulation speed, not actual end-to-end application throughput.")
	if data.Session.Status == network.SessionInterrupted {
		limitations = append(limitations, "Session was interrupted before normal stop; trailing metrics or open intervals reflect the last committed sample.")
	}

	return observations, explanations, limitations
}

// Compare compares two sessions, including shared locations and comparability warnings.
func Compare(a, b network.SessionData) ComparisonResult {
	sumA := Summarize(a)
	sumB := Summarize(b)
	res := ComparisonResult{
		SessionA: a.Session,
		SessionB: b.Session,
		SummaryA: sumA,
		SummaryB: sumB,
	}

	if sumA.RSSI.Count > 0 && sumB.RSSI.Count > 0 {
		d := sumB.RSSI.Mean - sumA.RSSI.Mean
		res.RSSIDeltaDBm = &d
	}
	if sumA.GatewayRTT.Count > 0 && sumB.GatewayRTT.Count > 0 {
		d := sumB.GatewayRTT.P95 - sumA.GatewayRTT.P95
		res.GatewayP95DeltaMs = &d
	}
	if sumA.ExternalRTT.Count > 0 && sumB.ExternalRTT.Count > 0 {
		d := sumB.ExternalRTT.P95 - sumA.ExternalRTT.P95
		res.ExternalP95DeltaMs = &d
	}
	if sumA.ExternalLoss.HasData && sumB.ExternalLoss.HasData {
		d := sumB.ExternalLoss.LossPct - sumA.ExternalLoss.LossPct
		res.ExternalLossDeltaPct = &d
	}

	locB := map[string]LocationStats{}
	for _, l := range sumB.Locations {
		locB[strings.ToLower(l.Label)] = l
	}
	for _, la := range sumA.Locations {
		if lb, ok := locB[strings.ToLower(la.Label)]; ok {
			comp := LocationComparison{
				Label:    la.Label,
				SamplesA: la.SampleCount,
				SamplesB: lb.SampleCount,
			}
			if la.RSSI.Count > 0 {
				v := la.RSSI.Mean
				comp.AvgRSSIA = &v
			}
			if lb.RSSI.Count > 0 {
				v := lb.RSSI.Mean
				comp.AvgRSSIB = &v
			}
			if comp.AvgRSSIA != nil && comp.AvgRSSIB != nil {
				d := *comp.AvgRSSIB - *comp.AvgRSSIA
				comp.RSSIDeltaDBm = &d
			}
			if la.ExternalRTT.Count > 0 {
				v := la.ExternalRTT.P95
				comp.ExtP95A = &v
			}
			if lb.ExternalRTT.Count > 0 {
				v := lb.ExternalRTT.P95
				comp.ExtP95B = &v
			}
			if comp.ExtP95A != nil && comp.ExtP95B != nil {
				d := *comp.ExtP95B - *comp.ExtP95A
				comp.ExtP95DeltaMs = &d
			}
			if la.ExternalLoss.HasData {
				v := la.ExternalLoss.LossPct
				comp.ExtLossA = &v
			}
			if lb.ExternalLoss.HasData {
				v := lb.ExternalLoss.LossPct
				comp.ExtLossB = &v
			}
			if comp.ExtLossA != nil && comp.ExtLossB != nil {
				d := *comp.ExtLossB - *comp.ExtLossA
				comp.ExtLossDeltaPct = &d
			}
			res.SharedLocations = append(res.SharedLocations, comp)
		}
	}

	// Comparability warnings
	if a.Session.IsDemo != b.Session.IsDemo {
		res.Warnings = append(res.Warnings, "One session is a synthetic demo recording and the other is a live capture; comparison is illustrative only.")
	}
	if a.Config.ExternalTarget != b.Config.ExternalTarget {
		res.Warnings = append(res.Warnings, fmt.Sprintf("External probe targets differ (%q vs %q); external latency comparisons may reflect different paths.",
			a.Config.ExternalTarget, b.Config.ExternalTarget))
	}
	if a.Config.IntervalMs != b.Config.IntervalMs {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Sampling intervals differ (%d ms vs %d ms); sample counts and event timing granularity differ.",
			a.Config.IntervalMs, b.Config.IntervalMs))
	}
	if a.Config.ProbeMode != b.Config.ProbeMode {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Probe modes differ (%q vs %q).", a.Config.ProbeMode, b.Config.ProbeMode))
	}
	if a.Session.InterfaceName != "" && b.Session.InterfaceName != "" && a.Session.InterfaceName != b.Session.InterfaceName {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Interfaces differ (%s vs %s).", a.Session.InterfaceName, b.Session.InterfaceName))
	}
	if !a.Session.RawIdentifiers || !b.Session.RawIdentifiers {
		res.Warnings = append(res.Warnings, "Pseudonyms (e.g., AP-01, GW-01) are scoped independently per session; matching pseudonyms across sessions do not guarantee the same physical hardware.")
	}
	if len(a.Samples) < 10 || len(b.Samples) < 10 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Low sample count (Session A: %d, Session B: %d); P95 and loss percentages have high variance.", len(a.Samples), len(b.Samples)))
	}
	return res
}

func calcIntStats(samples []network.Sample, pick func(network.Sample) network.IntMetric) NumericStats {
	st := NumericStats{TotalSamples: len(samples)}
	vals := make([]float64, 0, len(samples))
	for _, s := range samples {
		m := pick(s)
		switch m.Status {
		case network.StatusOK:
			vals = append(vals, float64(m.Value))
		case network.StatusUnavailable:
			st.UnavailableCount++
		case network.StatusUnsupported:
			st.UnsupportedCount++
		case network.StatusPermissionDenied:
			st.PermissionDeniedCount++
		case network.StatusTimeout:
			st.TimeoutCount++
		case network.StatusError:
			st.ErrorCount++
		}
	}
	return finishNumericStats(st, vals)
}

func calcFloatStats(samples []network.Sample, pick func(network.Sample) network.FloatMetric) NumericStats {
	st := NumericStats{TotalSamples: len(samples)}
	vals := make([]float64, 0, len(samples))
	for _, s := range samples {
		m := pick(s)
		switch m.Status {
		case network.StatusOK:
			vals = append(vals, m.Value)
		case network.StatusUnavailable:
			st.UnavailableCount++
		case network.StatusUnsupported:
			st.UnsupportedCount++
		case network.StatusPermissionDenied:
			st.PermissionDeniedCount++
		case network.StatusTimeout:
			st.TimeoutCount++
		case network.StatusError:
			st.ErrorCount++
		}
	}
	return finishNumericStats(st, vals)
}

func finishNumericStats(st NumericStats, vals []float64) NumericStats {
	st.Count = len(vals)
	if st.TotalSamples > 0 {
		st.AvailablePct = 100.0 * float64(st.Count) / float64(st.TotalSamples)
	}
	if len(vals) == 0 {
		return st
	}

	var sum, absDiffSum float64
	for i, v := range vals {
		sum += v
		if i > 0 {
			absDiffSum += math.Abs(v - vals[i-1])
		}
	}
	st.Mean = sum / float64(len(vals))
	if len(vals) > 1 {
		st.MeanAbsDiff = absDiffSum / float64(len(vals)-1)
	}

	var sqSum float64
	for _, v := range vals {
		d := v - st.Mean
		sqSum += d * d
	}
	st.StdDev = math.Sqrt(sqSum / float64(len(vals)))

	sorted := append([]float64(nil), vals...)
	sort.Float64s(sorted)
	st.Min = sorted[0]
	st.Max = sorted[len(sorted)-1]
	mid := len(sorted) / 2
	if len(sorted)%2 == 0 {
		st.Median = (sorted[mid-1] + sorted[mid]) / 2.0
	} else {
		st.Median = sorted[mid]
	}
	// Nearest-rank P95
	p95Idx := int(math.Ceil(0.95*float64(len(sorted)))) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= len(sorted) {
		p95Idx = len(sorted) - 1
	}
	st.P95 = sorted[p95Idx]
	return st
}

func calcLossStats(samples []network.Sample, pick func(network.Sample) network.FloatMetric) LossStats {
	var ls LossStats
	for _, s := range samples {
		m := pick(s)
		switch {
		case m.Status == network.StatusOK:
			ls.Attempted++
		case m.Status.IsAttemptedFailure():
			ls.Attempted++
			ls.Lost++
		default:
			ls.Skipped++
		}
	}
	if ls.Attempted > 0 {
		ls.HasData = true
		ls.LossPct = 100.0 * float64(ls.Lost) / float64(ls.Attempted)
	}
	return ls
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
