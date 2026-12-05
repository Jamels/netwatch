package probes

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

// Iperf3Available reports whether the iperf3 CLI tool exists in PATH.
func Iperf3Available() bool {
	_, err := exec.LookPath("iperf3")
	return err == nil
}

// RunIperf3 executes a bounded local throughput test against an explicitly configured iperf3 server.
func RunIperf3(ctx context.Context, server string, durationSec int) network.FloatMetric {
	const src = "iperf3"
	ts := time.Now()
	server = strings.TrimSpace(server)
	if server == "" {
		return network.MissingFloat("Mbps", src, network.StatusUnavailable, "no iperf3 server configured", ts)
	}
	bin, err := exec.LookPath("iperf3")
	if err != nil {
		return network.MissingFloat("Mbps", src, network.StatusUnsupported, "iperf3 binary not found in PATH", ts)
	}
	if durationSec <= 0 {
		durationSec = 3
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(durationSec+5)*time.Second)
	defer cancel()

	out, err := exec.CommandContext(cctx, bin, "-c", server, "-J", "-t", fmt.Sprintf("%d", durationSec)).Output()
	if err != nil {
		return network.MissingFloat("Mbps", src, network.StatusError, err.Error(), time.Now())
	}
	mbps, err := ParseIperf3JSON(out)
	if err != nil {
		return network.MissingFloat("Mbps", src, network.StatusError, err.Error(), time.Now())
	}
	return network.OKFloat(mbps, "Mbps", src, time.Now())
}

// ParseIperf3JSON extracts received (or sent) throughput in Mbps from `iperf3 -J` JSON output.
func ParseIperf3JSON(data []byte) (float64, error) {
	var parsed struct {
		End struct {
			SumReceived *struct {
				BitsPerSecond float64 `json:"bits_per_second"`
			} `json:"sum_received"`
			SumSent *struct {
				BitsPerSecond float64 `json:"bits_per_second"`
			} `json:"sum_sent"`
		} `json:"end"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return 0, err
	}
	if parsed.Error != "" {
		return 0, fmt.Errorf("iperf3 error: %s", parsed.Error)
	}
	if parsed.End.SumReceived != nil && parsed.End.SumReceived.BitsPerSecond > 0 {
		return parsed.End.SumReceived.BitsPerSecond / 1e6, nil
	}
	if parsed.End.SumSent != nil && parsed.End.SumSent.BitsPerSecond > 0 {
		return parsed.End.SumSent.BitsPerSecond / 1e6, nil
	}
	return 0, fmt.Errorf("iperf3 JSON missing throughput summary")
}
