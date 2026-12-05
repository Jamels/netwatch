package statistics

import (
	"fmt"
	"math"
	"sort"

	"github.com/Jamels/netwatch/internal/network"
)

// SignalDistribution summarizes RSSI quality bucket counts across valid samples.
type SignalDistribution struct {
	TotalOK   int     `json:"total_ok"`
	GoodCount int     `json:"good_count"` // >= -60 dBm
	FairCount int     `json:"fair_count"` // -72 .. -61 dBm
	WeakCount int     `json:"weak_count"` // < -72 dBm
	GoodPct   float64 `json:"good_pct"`
	FairPct   float64 `json:"fair_pct"`
	WeakPct   float64 `json:"weak_pct"`
}

// SignalBucketStats measures latency and packet loss conditioned on signal strength.
type SignalBucketStats struct {
	Bucket          string   `json:"bucket"`
	SampleCount     int      `json:"sample_count"`
	GatewayRTTMean  *float64 `json:"gateway_rtt_mean_ms,omitempty"`
	ExternalRTTMean *float64 `json:"external_rtt_mean_ms,omitempty"`
	ExternalLossPct *float64 `json:"external_loss_pct,omitempty"`
}

// CorrelationMetric reports Pearson correlation over paired StatusOK samples (never fabricated on small N).
type CorrelationMetric struct {
	Pair        string  `json:"pair"`
	SampleCount int     `json:"sample_count"`
	PearsonR    float64 `json:"pearson_r"`
	Available   bool    `json:"available"`
	Summary     string  `json:"summary"`
}

// TrendSessionPoint captures one chronological session's key metrics for trend analysis.
type TrendSessionPoint struct {
	SessionID       string   `json:"session_id"`
	Name            string   `json:"name"`
	StartedAt       string   `json:"started_at"`
	InterfaceName   string   `json:"interface_name"`
	IsDemo          bool     `json:"is_demo"`
	SampleCount     int      `json:"sample_count"`
	AvgRSSIDBm      *float64 `json:"avg_rssi_dbm,omitempty"`
	GatewayP95Ms    *float64 `json:"gateway_p95_ms,omitempty"`
	ExternalP95Ms   *float64 `json:"external_p95_ms,omitempty"`
	ExternalLossPct *float64 `json:"external_loss_pct,omitempty"`
}

// TrendReport summarizes multi-session baseline vs. latest regression detection.
type TrendReport struct {
	SessionCount        int                 `json:"session_count"`
	Points              []TrendSessionPoint `json:"points"`
	BaselineAvgRSSI     *float64            `json:"baseline_avg_rssi_dbm,omitempty"`
	LatestAvgRSSI       *float64            `json:"latest_avg_rssi_dbm,omitempty"`
	BaselineExtP95Ms    *float64            `json:"baseline_ext_p95_ms,omitempty"`
	LatestExtP95Ms      *float64            `json:"latest_ext_p95_ms,omitempty"`
	BaselineExtLossPct  *float64            `json:"baseline_ext_loss_pct,omitempty"`
	LatestExtLossPct    *float64            `json:"latest_ext_loss_pct,omitempty"`
	Regressions         []string            `json:"regressions,omitempty"`
	Improvements        []string            `json:"improvements,omitempty"`
	ComparabilityNotes  []string            `json:"comparability_notes,omitempty"`
}

func computeSignalDistribution(samples []network.Sample) SignalDistribution {
	var d SignalDistribution
	for _, s := range samples {
		if !s.Wireless.RSSI.Status.IsAvailable() {
			continue
		}
		d.TotalOK++
		switch {
		case s.Wireless.RSSI.Value >= -60:
			d.GoodCount++
		case s.Wireless.RSSI.Value >= -72:
			d.FairCount++
		default:
			d.WeakCount++
		}
	}
	if d.TotalOK > 0 {
		t := float64(d.TotalOK)
		d.GoodPct = 100.0 * float64(d.GoodCount) / t
		d.FairPct = 100.0 * float64(d.FairCount) / t
		d.WeakPct = 100.0 * float64(d.WeakCount) / t
	}
	return d
}

func computeSignalBuckets(samples []network.Sample) []SignalBucketStats {
	type bucketData struct {
		label string
		smps  []network.Sample
	}
	buckets := []bucketData{
		{label: "Good (>= -60 dBm)"},
		{label: "Fair (-61 to -72 dBm)"},
		{label: "Weak (< -72 dBm)"},
	}
	for _, s := range samples {
		if !s.Wireless.RSSI.Status.IsAvailable() {
			continue
		}
		switch {
		case s.Wireless.RSSI.Value >= -60:
			buckets[0].smps = append(buckets[0].smps, s)
		case s.Wireless.RSSI.Value >= -72:
			buckets[1].smps = append(buckets[1].smps, s)
		default:
			buckets[2].smps = append(buckets[2].smps, s)
		}
	}
	var out []SignalBucketStats
	for _, b := range buckets {
		if len(b.smps) == 0 {
			continue
		}
		sb := SignalBucketStats{
			Bucket:      b.label,
			SampleCount: len(b.smps),
		}
		gw := calcFloatStats(b.smps, func(s network.Sample) network.FloatMetric { return s.Perf.GatewayRTT })
		if gw.Count > 0 {
			v := gw.Mean
			sb.GatewayRTTMean = &v
		}
		ext := calcFloatStats(b.smps, func(s network.Sample) network.FloatMetric { return s.Perf.ExternalRTT })
		if ext.Count > 0 {
			v := ext.Mean
			sb.ExternalRTTMean = &v
		}
		loss := calcLossStats(b.smps, func(s network.Sample) network.FloatMetric { return s.Perf.ExternalRTT })
		if loss.HasData {
			v := loss.LossPct
			sb.ExternalLossPct = &v
		}
		out = append(out, sb)
	}
	return out
}

func computeCorrelations(samples []network.Sample) []CorrelationMetric {
	var out []CorrelationMetric

	out = append(out, pearsonPair("RSSI vs Gateway RTT", samples,
		func(s network.Sample) (float64, bool) {
			return float64(s.Wireless.RSSI.Value), s.Wireless.RSSI.Status.IsAvailable()
		},
		func(s network.Sample) (float64, bool) {
			return s.Perf.GatewayRTT.Value, s.Perf.GatewayRTT.Status.IsAvailable()
		},
		true,
	))

	out = append(out, pearsonPair("RSSI vs External RTT", samples,
		func(s network.Sample) (float64, bool) {
			return float64(s.Wireless.RSSI.Value), s.Wireless.RSSI.Status.IsAvailable()
		},
		func(s network.Sample) (float64, bool) {
			return s.Perf.ExternalRTT.Value, s.Perf.ExternalRTT.Status.IsAvailable()
		},
		true,
	))

	out = append(out, pearsonPair("Gateway RTT vs External RTT", samples,
		func(s network.Sample) (float64, bool) {
			return s.Perf.GatewayRTT.Value, s.Perf.GatewayRTT.Status.IsAvailable()
		},
		func(s network.Sample) (float64, bool) {
			return s.Perf.ExternalRTT.Value, s.Perf.ExternalRTT.Status.IsAvailable()
		},
		false,
	))

	return out
}

func pearsonPair(name string, samples []network.Sample, pickX, pickY func(network.Sample) (float64, bool), expectInverse bool) CorrelationMetric {
	var xs, ys []float64
	for _, s := range samples {
		x, xok := pickX(s)
		y, yok := pickY(s)
		if xok && yok {
			xs = append(xs, x)
			ys = append(ys, y)
		}
	}
	n := len(xs)
	if n < 8 {
		return CorrelationMetric{
			Pair:        name,
			SampleCount: n,
			Available:   false,
			Summary:     fmt.Sprintf("Insufficient paired samples (n=%d, need >= 8)", n),
		}
	}
	var sumX, sumY float64
	for i := 0; i < n; i++ {
		sumX += xs[i]
		sumY += ys[i]
	}
	meanX := sumX / float64(n)
	meanY := sumY / float64(n)
	var num, denX, denY float64
	for i := 0; i < n; i++ {
		dx := xs[i] - meanX
		dy := ys[i] - meanY
		num += dx * dy
		denX += dx * dx
		denY += dy * dy
	}
	den := math.Sqrt(denX * denY)
	if den < 1e-9 {
		return CorrelationMetric{
			Pair:        name,
			SampleCount: n,
			Available:   false,
			Summary:     fmt.Sprintf("Near-zero variance across n=%d samples", n),
		}
	}
	r := num / den
	strength := "weak/negligible"
	absR := math.Abs(r)
	switch {
	case absR >= 0.7:
		strength = "strong"
	case absR >= 0.4:
		strength = "moderate"
	}
	dir := "positive"
	if r < 0 {
		dir = "negative"
	}
	interp := fmt.Sprintf("%s %s correlation (r=%.2f, n=%d)", strength, dir, r, n)
	if expectInverse && r <= -0.4 {
		interp += " — weaker signal coincides with higher latency"
	} else if !expectInverse && r >= 0.4 {
		interp += " — external spikes track local gateway latency"
	}
	return CorrelationMetric{
		Pair:        name,
		SampleCount: n,
		PearsonR:    r,
		Available:   true,
		Summary:     interp,
	}
}

func classifyLocationHealth(loc LocationStats) (string, []string) {
	var reasons []string
	if loc.RSSI.Count > 0 && loc.RSSI.Mean < -72 {
		reasons = append(reasons, fmt.Sprintf("weak avg RSSI (%.1f dBm)", loc.RSSI.Mean))
	}
	if loc.ExternalLoss.HasData && loc.ExternalLoss.LossPct >= 5.0 {
		reasons = append(reasons, fmt.Sprintf("packet loss %.1f%%", loc.ExternalLoss.LossPct))
	} else if loc.GatewayLoss.HasData && loc.GatewayLoss.LossPct >= 2.0 {
		reasons = append(reasons, fmt.Sprintf("gateway loss %.1f%%", loc.GatewayLoss.LossPct))
	}
	if loc.GatewayRTT.Count > 0 && loc.GatewayRTT.P95 >= 30.0 {
		reasons = append(reasons, fmt.Sprintf("high GW P95 (%.1f ms)", loc.GatewayRTT.P95))
	}
	if loc.ExternalRTT.Count > 0 && loc.ExternalRTT.P95 >= 100.0 {
		reasons = append(reasons, fmt.Sprintf("high Ext P95 (%.1f ms)", loc.ExternalRTT.P95))
	}
	if len(reasons) == 0 {
		return "healthy", nil
	}
	if (loc.ExternalLoss.HasData && loc.ExternalLoss.LossPct >= 10.0) || (loc.RSSI.Count > 0 && loc.RSSI.Mean < -78) {
		return "weak_coverage", reasons
	}
	if len(reasons) >= 2 {
		return "unstable", reasons
	}
	return "degraded", reasons
}

// AnalyzeTrends evaluates chronological sessions against a historical baseline (earlier median vs. latest).
func AnalyzeTrends(sessions []network.SessionData) TrendReport {
	// Sort chronologically by StartedAt ascending
	ordered := append([]network.SessionData(nil), sessions...)
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].Session.StartedAt.Before(ordered[j].Session.StartedAt)
	})

	rep := TrendReport{
		SessionCount: len(ordered),
		Points:       make([]TrendSessionPoint, 0, len(ordered)),
	}
	if len(ordered) == 0 {
		return rep
	}

	var rssiHist, extP95Hist, lossHist []float64
	ifaces := map[string]bool{}
	targets := map[string]bool{}
	demoCount := 0

	for idx, sd := range ordered {
		sum := Summarize(sd)
		pt := TrendSessionPoint{
			SessionID:     sd.Session.ID,
			Name:          sd.Session.Name,
			StartedAt:     sd.Session.StartedAt.UTC().Format("2006-01-02 15:04"),
			InterfaceName: sd.Session.InterfaceName,
			IsDemo:        sd.Session.IsDemo,
			SampleCount:   sum.SampleCount,
		}
		if sd.Session.InterfaceName != "" {
			ifaces[sd.Session.InterfaceName] = true
		}
		if sd.Config.ExternalTarget != "" {
			targets[sd.Config.ExternalTarget] = true
		}
		if sd.Session.IsDemo {
			demoCount++
		}
		if sum.RSSI.Count > 0 {
			v := sum.RSSI.Mean
			pt.AvgRSSIDBm = &v
			if idx < len(ordered)-1 {
				rssiHist = append(rssiHist, v)
			} else {
				rep.LatestAvgRSSI = &v
			}
		}
		if sum.GatewayRTT.Count > 0 {
			v := sum.GatewayRTT.P95
			pt.GatewayP95Ms = &v
		}
		if sum.ExternalRTT.Count > 0 {
			v := sum.ExternalRTT.P95
			pt.ExternalP95Ms = &v
			if idx < len(ordered)-1 {
				extP95Hist = append(extP95Hist, v)
			} else {
				rep.LatestExtP95Ms = &v
			}
		}
		if sum.ExternalLoss.HasData {
			v := sum.ExternalLoss.LossPct
			pt.ExternalLossPct = &v
			if idx < len(ordered)-1 {
				lossHist = append(lossHist, v)
			} else {
				rep.LatestExtLossPct = &v
			}
		}
		rep.Points = append(rep.Points, pt)
	}

	if len(rssiHist) > 0 {
		b := medianFloat(rssiHist)
		rep.BaselineAvgRSSI = &b
		if rep.LatestAvgRSSI != nil {
			d := *rep.LatestAvgRSSI - b
			if d <= -5.0 {
				rep.Regressions = append(rep.Regressions, fmt.Sprintf("Average RSSI dropped %.1f dBm vs baseline (%.1f -> %.1f dBm).", -d, b, *rep.LatestAvgRSSI))
			} else if d >= 5.0 {
				rep.Improvements = append(rep.Improvements, fmt.Sprintf("Average RSSI improved +%.1f dBm vs baseline (%.1f -> %.1f dBm).", d, b, *rep.LatestAvgRSSI))
			}
		}
	}
	if len(extP95Hist) > 0 {
		b := medianFloat(extP95Hist)
		rep.BaselineExtP95Ms = &b
		if rep.LatestExtP95Ms != nil {
			d := *rep.LatestExtP95Ms - b
			if d >= 10.0 && *rep.LatestExtP95Ms >= b*1.25 {
				rep.Regressions = append(rep.Regressions, fmt.Sprintf("External P95 latency regressed +%.1f ms vs baseline (%.1f -> %.1f ms).", d, b, *rep.LatestExtP95Ms))
			} else if d <= -10.0 && *rep.LatestExtP95Ms <= b*0.8 {
				rep.Improvements = append(rep.Improvements, fmt.Sprintf("External P95 latency improved %.1f ms vs baseline (%.1f -> %.1f ms).", -d, b, *rep.LatestExtP95Ms))
			}
		}
	}
	if len(lossHist) > 0 {
		b := medianFloat(lossHist)
		rep.BaselineExtLossPct = &b
		if rep.LatestExtLossPct != nil {
			d := *rep.LatestExtLossPct - b
			if d >= 2.0 {
				rep.Regressions = append(rep.Regressions, fmt.Sprintf("External packet loss increased +%.1f%% vs baseline (%.1f%% -> %.1f%%).", d, b, *rep.LatestExtLossPct))
			} else if d <= -2.0 {
				rep.Improvements = append(rep.Improvements, fmt.Sprintf("External packet loss improved %.1f%% vs baseline (%.1f%% -> %.1f%%).", -d, b, *rep.LatestExtLossPct))
			}
		}
	}

	if len(ifaces) > 1 {
		rep.ComparabilityNotes = append(rep.ComparabilityNotes, "Sessions span multiple network interfaces; hardware/driver differences may affect baselines.")
	}
	if len(targets) > 1 {
		rep.ComparabilityNotes = append(rep.ComparabilityNotes, "External probe targets differ across sessions; external RTT trends may reflect different endpoints.")
	}
	if demoCount > 0 && demoCount < len(ordered) {
		rep.ComparabilityNotes = append(rep.ComparabilityNotes, "Mix of synthetic demo and real sessions; interpret trends cautiously.")
	}
	return rep
}

func medianFloat(vals []float64) float64 {
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	n := len(cp)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2.0
}
