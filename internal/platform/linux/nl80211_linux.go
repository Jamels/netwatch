//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mdlayher/wifi"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/oui"
	"github.com/Jamels/netwatch/internal/platform"
)

func collectNL80211(_ context.Context, targetIface string) (network.WirelessMetrics, bool, error) {
	ts := time.Now()
	const src = "nl80211"

	client, err := wifi.New()
	if err != nil {
		return network.WirelessMetrics{}, false, err
	}
	defer client.Close()

	ifis, err := client.Interfaces()
	if err != nil {
		return network.WirelessMetrics{}, false, err
	}

	var selected *wifi.Interface
	for _, ifi := range ifis {
		if ifi.Name == "" {
			continue
		}
		if targetIface != "" && ifi.Name == targetIface {
			selected = ifi
			break
		}
		if targetIface == "" && ifi.Type == wifi.InterfaceTypeStation {
			selected = ifi
			break
		}
	}
	if selected == nil && targetIface == "" && len(ifis) > 0 {
		for _, ifi := range ifis {
			if ifi.Name != "" {
				selected = ifi
				break
			}
		}
	}
	if selected == nil {
		reason := "no nl80211 wireless interface found"
		if targetIface != "" {
			reason = fmt.Sprintf("interface %s is not an nl80211 wireless interface", targetIface)
		}
		return missingWirelessMetrics(targetIface, src, network.StatusUnsupported, reason, ts), false, nil
	}

	wm := missingWirelessMetrics(selected.Name, src, network.StatusUnavailable, "not associated", ts)
	wm.PowerOn = readOperState(selected.Name, 0) != "down"

	if selected.Frequency > 0 {
		wm.FrequencyMHz = network.OKInt(selected.Frequency, "MHz", src, ts)
		if ch := platform.FreqToChannel(selected.Frequency); ch > 0 {
			wm.Channel = network.OKInt(ch, "", src, ts)
		}
		if b := platform.FreqToBand(selected.Frequency); b != "" {
			wm.Band = network.OKString(b, src, ts)
		}
	}
	if w := nlChannelWidthMHz(selected.ChannelWidth); w > 0 {
		wm.ChannelWidthMHz = network.OKInt(w, "MHz", src, ts)
	}

	bss, bssErr := client.BSS(selected)
	if bssErr == nil && bss != nil && (bss.Status == wifi.BSSStatusAssociated || bss.Status == wifi.BSSStatusIBSSJoined) {
		wm.Associated = true
		if bss.SSID != "" {
			wm.SSID = network.OKString(bss.SSID, src, ts)
		}
		if len(bss.BSSID) > 0 {
			wm.BSSID = network.OKString(strings.ToLower(bss.BSSID.String()), src, ts)
		}
		if sec, ok := classifyNL80211RSN(bss.RSN); ok {
			wm.Security = network.OKString(sec, src, ts)
		} else {
			wm.Security = network.MissingString(src, network.StatusUnavailable, "RSN IE not reported by nl80211 driver", ts)
		}
		if bss.Frequency > 0 {
			wm.FrequencyMHz = network.OKInt(bss.Frequency, "MHz", src, ts)
			if ch := platform.FreqToChannel(bss.Frequency); ch > 0 {
				wm.Channel = network.OKInt(ch, "", src, ts)
			}
			if b := platform.FreqToBand(bss.Frequency); b != "" {
				wm.Band = network.OKString(b, src, ts)
			}
		}
		if bss.Signal < 0 {
			wm.RSSI = network.OKInt(int(bss.Signal)/100, "dBm", src, ts)
		}
	} else if bssErr != nil && errors.Is(bssErr, os.ErrPermission) {
		wm.SSID = network.MissingString(src, network.StatusPermissionDenied, "permission denied reading BSS", ts)
		wm.BSSID = network.MissingString(src, network.StatusPermissionDenied, "permission denied reading BSS", ts)
		wm.Security = network.MissingString(src, network.StatusPermissionDenied, "permission denied reading BSS", ts)
	}

	stations, stErr := client.StationInfo(selected)
	if stErr == nil && len(stations) > 0 {
		st := stations[0]
		wm.Associated = true
		if st.SignalAverage < 0 {
			wm.RSSI = network.OKInt(st.SignalAverage, "dBm", src, ts)
		} else if st.Signal < 0 {
			wm.RSSI = network.OKInt(st.Signal, "dBm", src, ts)
		}
		if st.TransmitBitrate > 0 {
			wm.TxRateMbps = network.OKFloat(float64(st.TransmitBitrate)/1e6, "Mbps", src, ts)
		} else if st.TransmitRateInfo.Bitrate > 0 {
			wm.TxRateMbps = network.OKFloat(float64(st.TransmitRateInfo.Bitrate)/10.0, "Mbps", src, ts)
		}
		if st.ReceiveBitrate > 0 {
			wm.RxRateMbps = network.OKFloat(float64(st.ReceiveBitrate)/1e6, "Mbps", src, ts)
		} else if st.ReceiveRateInfo.Bitrate > 0 {
			wm.RxRateMbps = network.OKFloat(float64(st.ReceiveRateInfo.Bitrate)/10.0, "Mbps", src, ts)
		}
		if std := modulationToStandard(st.TransmitRateInfo.ModulationType); std != "" {
			wm.Standard = network.OKString(std, src, ts)
		} else if std := modulationToStandard(st.ReceiveRateInfo.ModulationType); std != "" {
			wm.Standard = network.OKString(std, src, ts)
		}
		if !wm.ChannelWidthMHz.Status.IsAvailable() {
			if w := nlChannelWidthMHz(st.TransmitRateInfo.ChannelWidth); w > 0 {
				wm.ChannelWidthMHz = network.OKInt(w, "MHz", src, ts)
			}
		}
	}

	if surveys, sErr := client.SurveyInfo(selected); sErr == nil && len(surveys) > 0 {
		activeFreq := 0
		if wm.FrequencyMHz.Status.IsAvailable() {
			activeFreq = wm.FrequencyMHz.Value
		}
		var chosen *wifi.SurveyInfo
		for _, sv := range surveys {
			if sv.Noise >= 0 {
				continue
			}
			if activeFreq > 0 && sv.Frequency == activeFreq {
				chosen = sv
				break
			}
			if sv.InUse && chosen == nil {
				chosen = sv
			}
		}
		if chosen != nil && chosen.Noise < 0 {
			wm.NoiseFloor = network.OKInt(chosen.Noise, "dBm", src, ts)
			if wm.RSSI.Status.IsAvailable() {
				wm.SNR = network.OKInt(wm.RSSI.Value-chosen.Noise, "dB", src, ts)
			}
		} else {
			wm.NoiseFloor = network.MissingInt("dBm", src, network.StatusUnsupported, "driver did not report channel noise floor", ts)
			wm.SNR = network.MissingInt("dB", src, network.StatusUnsupported, "requires noise floor", ts)
		}
	} else {
		wm.NoiseFloor = network.MissingInt("dBm", src, network.StatusUnsupported, "driver did not expose survey noise floor", ts)
		wm.SNR = network.MissingInt("dB", src, network.StatusUnsupported, "requires noise floor", ts)
	}

	return wm, true, nil
}

func scanNearbyNL80211(targetIface string) ([]network.NearbyAP, network.MetricStatus, string, error) {
	client, err := wifi.New()
	if err != nil {
		return nil, network.StatusUnsupported, err.Error(), nil
	}
	defer client.Close()

	ifis, err := client.Interfaces()
	if err != nil {
		return nil, network.StatusError, err.Error(), nil
	}
	var selected *wifi.Interface
	for _, ifi := range ifis {
		if ifi.Name == "" {
			continue
		}
		if targetIface == "" || ifi.Name == targetIface {
			selected = ifi
			break
		}
	}
	if selected == nil {
		return nil, network.StatusUnsupported, "no wireless interface available for scan", nil
	}

	bsses, err := client.AccessPoints(selected)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, network.StatusPermissionDenied, "permission denied accessing cached scan results (CAP_NET_ADMIN may be required for active scan)", nil
		}
		return nil, network.StatusError, err.Error(), nil
	}
	out := make([]network.NearbyAP, 0, len(bsses))
	for _, b := range bsses {
		if len(b.BSSID) == 0 {
			continue
		}
		rssi := 0
		if b.Signal < 0 {
			rssi = int(b.Signal) / 100
		}
		out = append(out, network.NearbyAP{
			SSID:         b.SSID,
			BSSID:        strings.ToLower(b.BSSID.String()),
			RSSI:         rssi,
			FrequencyMHz: b.Frequency,
			Channel:      platform.FreqToChannel(b.Frequency),
			Band:         platform.FreqToBand(b.Frequency),
		})
	}
	return out, network.StatusOK, "", nil
}

func nl80211WifiNames() map[string]bool {
	names := map[string]bool{}
	client, err := wifi.New()
	if err != nil {
		return names
	}
	defer client.Close()
	ifis, err := client.Interfaces()
	if err != nil {
		return names
	}
	for _, ifi := range ifis {
		if ifi.Name != "" {
			names[ifi.Name] = true
		}
	}
	return names
}

func nlChannelWidthMHz(w wifi.ChannelWidth) int {
	switch w {
	case wifi.ChannelWidth20NoHT, wifi.ChannelWidth20:
		return 20
	case wifi.ChannelWidth40:
		return 40
	case wifi.ChannelWidth80, wifi.ChannelWidth80P80:
		return 80
	case wifi.ChannelWidth160:
		return 160
	case wifi.ChannelWidth320:
		return 320
	default:
		return 0
	}
}

func modulationToStandard(m wifi.RateModulationInfoType) string {
	switch m {
	case wifi.RateModulationInfoTypeEHT:
		return "802.11be (Wi-Fi 7)"
	case wifi.RateModulationInfoTypeHE:
		return "802.11ax (Wi-Fi 6)"
	case wifi.RateModulationInfoTypeVHT:
		return "802.11ac (Wi-Fi 5)"
	case wifi.RateModulationInfoTypeHT:
		return "802.11n (Wi-Fi 4)"
	case wifi.RateModulationInfoTypeLegacy:
		return "802.11a/b/g"
	default:
		return ""
	}
}

func classifyNL80211RSN(rsn wifi.RSNInfo) (string, bool) {
	if !rsn.IsInitialized() {
		return "", false
	}
	var hasSAE, hasPSK, has8021X, hasWPA3Ent, hasOWE bool
	for _, akm := range rsn.AKMs {
		switch akm {
		case wifi.RSNAkmSAE, wifi.RSNAkmFTSAE:
			hasSAE = true
		case wifi.RSNAkmPSK, wifi.RSNAkmFTPSK, wifi.RSNAkmPSKSHA256, wifi.RSNAkmPSKSHA384, wifi.RSNAkmFTPSKSHA384:
			hasPSK = true
		case wifi.RSNAkm8021X, wifi.RSNAkmFT8021X, wifi.RSNAkm8021XSHA256:
			has8021X = true
		case wifi.RSNAkm8021XSuiteB, wifi.RSNAkm8021XCNSA, wifi.RSNAkmFT8021XSHA384:
			hasWPA3Ent = true
		case wifi.RSNAKM(0x000FAC12): // IEEE 802.11 OWE (AKM suite type 18)
			hasOWE = true
		}
	}
	switch {
	case hasSAE && hasPSK:
		return "WPA2/WPA3 Transition", true
	case hasSAE:
		return "WPA3 Personal", true
	case hasWPA3Ent:
		return "WPA3 Enterprise", true
	case has8021X:
		return "WPA2 Enterprise", true
	case hasPSK:
		return "WPA2 Personal", true
	case hasOWE:
		return "OWE (Enhanced Open)", true
	case len(rsn.PairwiseCiphers) > 0:
		for _, c := range rsn.PairwiseCiphers {
			if c == wifi.RSNCipherGCMP128 || c == wifi.RSNCipherGCMP256 {
				return "WPA3 / GCMP", true
			}
			if c == wifi.RSNCipherCCMP128 || c == wifi.RSNCipherCCMP256 {
				return "WPA2 (AES-CCMP)", true
			}
			if c == wifi.RSNCipherTKIP {
				return "WPA (TKIP)", true
			}
			if c == wifi.RSNCipherWEP40 || c == wifi.RSNCipherWEP104 {
				return "WEP", true
			}
		}
	}
	return "", false
}

func missingWirelessMetrics(iface, src string, status network.MetricStatus, reason string, ts time.Time) network.WirelessMetrics {
	return network.WirelessMetrics{
		Interface:         network.OKString(iface, src, ts),
		PowerOn:           false,
		Associated:        false,
		SSID:              network.MissingString(src, status, reason, ts),
		BSSID:             network.MissingString(src, status, reason, ts),
		BSSIDVendor:       network.MissingString(oui.SourceName, status, "BSSID unavailable", ts),
		APAlias:           network.MissingString("manual", network.StatusUnavailable, "no manual AP alias", ts),
		Security:          network.MissingString(src, status, reason, ts),
		RSSI:              network.MissingInt("dBm", src, status, reason, ts),
		NoiseFloor:        network.MissingInt("dBm", src, status, reason, ts),
		SNR:               network.MissingInt("dB", src, status, reason, ts),
		FrequencyMHz:      network.MissingInt("MHz", src, status, reason, ts),
		Band:              network.MissingString(src, status, reason, ts),
		Channel:           network.MissingInt("", src, status, reason, ts),
		ChannelWidthMHz:   network.MissingInt("MHz", src, status, reason, ts),
		TxRateMbps:        network.MissingFloat("Mbps", src, status, reason, ts),
		RxRateMbps:        network.MissingFloat("Mbps", src, status, reason, ts),
		Standard:          network.MissingString(src, status, reason, ts),
		NearbyAPCount:     network.MissingInt("aps", src, network.StatusUnavailable, "nearby scan disabled", ts),
		ChannelCongestion: network.MissingString(src, network.StatusUnavailable, "nearby scan disabled", ts),
	}
}
