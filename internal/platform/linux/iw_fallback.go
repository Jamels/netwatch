//go:build linux

package linux

import (
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/platform"
)

func iwBinaryPath() string {
	p, err := exec.LookPath("iw")
	if err != nil {
		return ""
	}
	return p
}

func collectIW(ctx context.Context, iface string) (network.WirelessMetrics, bool, error) {
	iwBin := iwBinaryPath()
	ts := time.Now()
	if iwBin == "" {
		return missingWirelessMetrics(iface, "iw", network.StatusUnsupported, "iw command not installed", ts), false, nil
	}
	if iface == "" {
		devOut, err := runCmdTimeout(ctx, 1500*time.Millisecond, iwBin, "dev")
		if err != nil {
			return missingWirelessMetrics("", "iw", network.StatusError, err.Error(), ts), false, err
		}
		for _, line := range strings.Split(devOut, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "Interface ") {
				iface = strings.TrimSpace(strings.TrimPrefix(line, "Interface "))
				break
			}
		}
		if iface == "" {
			return missingWirelessMetrics("", "iw", network.StatusUnsupported, "no wireless interface detected by iw", ts), false, nil
		}
	}

	linkOut, err := runCmdTimeout(ctx, 1500*time.Millisecond, iwBin, "dev", iface, "link")
	if err != nil {
		return missingWirelessMetrics(iface, "iw-link", network.StatusError, err.Error(), ts), false, err
	}
	wm := ParseIWLink(linkOut, iface, ts)

	if infoOut, err := runCmdTimeout(ctx, 1500*time.Millisecond, iwBin, "dev", iface, "info"); err == nil {
		ch, freq, width := ParseIWInfo(infoOut)
		if !wm.Channel.Status.IsAvailable() && ch > 0 {
			wm.Channel = network.OKInt(ch, "", "iw-info", ts)
		}
		if !wm.FrequencyMHz.Status.IsAvailable() && freq > 0 {
			wm.FrequencyMHz = network.OKInt(freq, "MHz", "iw-info", ts)
			if band := platform.FreqToBand(freq); band != "" {
				wm.Band = network.OKString(band, "iw-info", ts)
			}
		}
		if !wm.ChannelWidthMHz.Status.IsAvailable() && width > 0 {
			wm.ChannelWidthMHz = network.OKInt(width, "MHz", "iw-info", ts)
		}
	}

	if surveyOut, err := runCmdTimeout(ctx, 1500*time.Millisecond, iwBin, "dev", iface, "survey", "dump"); err == nil {
		activeFreq := 0
		if wm.FrequencyMHz.Status.IsAvailable() {
			activeFreq = wm.FrequencyMHz.Value
		}
		if noise, ok := ParseIWSurvey(surveyOut, activeFreq); ok {
			wm.NoiseFloor = network.OKInt(noise, "dBm", "iw-survey", ts)
			if wm.RSSI.Status.IsAvailable() {
				wm.SNR = network.OKInt(wm.RSSI.Value-noise, "dB", "iw-survey", ts)
			}
		}
	}

	return wm, true, nil
}

func scanNearbyIW(ctx context.Context, iface string) ([]network.NearbyAP, network.MetricStatus, string, error) {
	iwBin := iwBinaryPath()
	if iwBin == "" {
		return nil, network.StatusUnsupported, "iw command not installed", nil
	}
	if iface == "" {
		return nil, network.StatusUnsupported, "no wireless interface specified", nil
	}
	out, err := runCmdTimeout(ctx, 2*time.Second, iwBin, "dev", iface, "scan", "dump")
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "permission") || strings.Contains(msg, "operation not permitted") {
			return nil, network.StatusPermissionDenied, err.Error(), nil
		}
		return nil, network.StatusError, err.Error(), nil
	}
	return ParseIWScanDump(out), network.StatusOK, "", nil
}

func scanSecurityIW(ctx context.Context, iface, targetBSSID string) (string, bool) {
	iwBin := iwBinaryPath()
	if iwBin == "" || iface == "" || targetBSSID == "" {
		return "", false
	}
	// Cached kernel scan dump only (read-only, never triggers an active RF scan).
	out, err := runCmdTimeout(ctx, 1200*time.Millisecond, iwBin, "dev", iface, "scan", "dump")
	if err != nil {
		return "", false
	}
	return ParseIWScanSecurity(out, targetBSSID)
}

func runCmdTimeout(ctx context.Context, d time.Duration, bin string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		return string(b), err
	}
	return string(b), nil
}
