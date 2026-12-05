package darwin

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/oui"
	"github.com/Jamels/netwatch/internal/platform"
)

// CoreWLANSnapshot mirrors the fields collected from Apple CoreWLAN.
type CoreWLANSnapshot struct {
	InterfaceName  string  `json:"interface_name"`
	PowerOn        bool    `json:"power_on"`
	ServiceActive  bool    `json:"service_active"`
	Associated     bool    `json:"associated"`
	SSID           string  `json:"ssid"`
	BSSID          string  `json:"bssid"`
	RSSI           int     `json:"rssi"`
	Noise          int     `json:"noise"`
	TransmitRate   float64 `json:"transmit_rate"`
	ChannelNumber  int     `json:"channel_number"`
	ChannelBand    int     `json:"channel_band"`
	ChannelWidth   int     `json:"channel_width"`
	PHYMode        int     `json:"phy_mode"`
	Security       int     `json:"security"`
	HasSecurity    bool    `json:"has_security"`
	LocationStatus int     `json:"location_status"` // CLAuthorizationStatus
	Error          string  `json:"error,omitempty"`
}

const locationDeniedHint = "macOS hides SSID and BSSID from CLI binaries without Location Services authorization (System Settings > Privacy & Security > Location Services)"

// SnapshotToWirelessMetrics converts a CoreWLANSnapshot to normalized WirelessMetrics.
func SnapshotToWirelessMetrics(snap CoreWLANSnapshot, src string, ts time.Time) network.WirelessMetrics {
	if snap.Error != "" {
		return missingMacWireless(snap.InterfaceName, src, network.StatusError, snap.Error, ts)
	}
	wm := missingMacWireless(snap.InterfaceName, src, network.StatusUnavailable, "not associated", ts)
	wm.PowerOn = snap.PowerOn

	if !snap.PowerOn {
		return missingMacWireless(snap.InterfaceName, src, network.StatusUnavailable, "Wi-Fi interface is powered off", ts)
	}
	if !snap.Associated && snap.RSSI == 0 && snap.ChannelNumber == 0 {
		return wm
	}
	wm.Associated = true

	if snap.SSID != "" && !strings.EqualFold(snap.SSID, "<redacted>") {
		wm.SSID = network.OKString(snap.SSID, src, ts)
	} else if snap.LocationStatus != 3 && snap.LocationStatus != 4 {
		wm.SSID = network.MissingString(src, network.StatusPermissionDenied, locationDeniedHint, ts)
	}

	if snap.BSSID != "" && !strings.EqualFold(snap.BSSID, "<redacted>") {
		wm.BSSID = network.OKString(strings.ToLower(snap.BSSID), src, ts)
	} else if snap.LocationStatus != 3 && snap.LocationStatus != 4 {
		wm.BSSID = network.MissingString(src, network.StatusPermissionDenied, locationDeniedHint, ts)
	}

	if snap.HasSecurity {
		if secStr := cwSecurityString(snap.Security); secStr != "" {
			wm.Security = network.OKString(secStr, src, ts)
		} else {
			wm.Security = network.MissingString(src, network.StatusUnavailable, "unknown CoreWLAN security mode", ts)
		}
	} else {
		wm.Security = network.MissingString(src, network.StatusUnavailable, "security protocol unavailable", ts)
	}

	if snap.RSSI < 0 {
		wm.RSSI = network.OKInt(snap.RSSI, "dBm", src, ts)
	}
	if snap.Noise < 0 {
		wm.NoiseFloor = network.OKInt(snap.Noise, "dBm", src, ts)
		if wm.RSSI.Status.IsAvailable() {
			wm.SNR = network.OKInt(wm.RSSI.Value-snap.Noise, "dB", src, ts)
		}
	}
	if snap.TransmitRate > 0 {
		wm.TxRateMbps = network.OKFloat(snap.TransmitRate, "Mbps", src, ts)
	}
	wm.RxRateMbps = network.MissingFloat("Mbps", src, network.StatusUnsupported, "CoreWLAN exposes transmitRate only", ts)

	if snap.ChannelNumber > 0 {
		wm.Channel = network.OKInt(snap.ChannelNumber, "", src, ts)
	}
	if band := cwBandString(snap.ChannelBand); band != "" {
		wm.Band = network.OKString(band, src, ts)
	}
	if w := cwWidthMHz(snap.ChannelWidth); w > 0 {
		wm.ChannelWidthMHz = network.OKInt(w, "MHz", src, ts)
	}
	if std := cwPHYModeString(snap.PHYMode); std != "" {
		wm.Standard = network.OKString(std, src, ts)
	}
	return wm
}

func cwBandString(b int) string {
	switch b {
	case 1:
		return "2.4 GHz"
	case 2:
		return "5 GHz"
	case 3:
		return "6 GHz"
	default:
		return ""
	}
}

func cwWidthMHz(w int) int {
	switch w {
	case 1:
		return 20
	case 2:
		return 40
	case 3:
		return 80
	case 4:
		return 160
	default:
		return 0
	}
}

func cwPHYModeString(m int) string {
	switch m {
	case 1:
		return "802.11a"
	case 2:
		return "802.11b"
	case 3:
		return "802.11g"
	case 4:
		return "802.11n (Wi-Fi 4)"
	case 5:
		return "802.11ac (Wi-Fi 5)"
	case 6:
		return "802.11ax (Wi-Fi 6)"
	case 7:
		return "802.11be (Wi-Fi 7)"
	default:
		return ""
	}
}

func cwSecurityString(sec int) string {
	switch sec {
	case 0: // kCWSecurityNone
		return "Open"
	case 1: // kCWSecurityWEP
		return "WEP"
	case 2: // kCWSecurityWPAPersonal
		return "WPA Personal"
	case 3: // kCWSecurityWPAPersonalMixed
		return "WPA/WPA2 Personal"
	case 4: // kCWSecurityWPA2Personal
		return "WPA2 Personal"
	case 5: // kCWSecurityPersonal
		return "Personal"
	case 6: // kCWSecurityDynamicWEP
		return "Dynamic WEP"
	case 7: // kCWSecurityWPAEnterprise
		return "WPA Enterprise"
	case 8: // kCWSecurityWPAEnterpriseMixed
		return "WPA/WPA2 Enterprise"
	case 9: // kCWSecurityWPA2Enterprise
		return "WPA2 Enterprise"
	case 10: // kCWSecurityEnterprise
		return "Enterprise"
	case 11: // kCWSecurityWPA3Personal
		return "WPA3 Personal"
	case 12: // kCWSecurityWPA3Enterprise
		return "WPA3 Enterprise"
	case 13: // kCWSecurityWPA3Transition
		return "WPA2/WPA3 Transition"
	case 14: // kCWSecurityOWE
		return "OWE (Enhanced Open)"
	case 15: // kCWSecurityOWETransition
		return "OWE Transition"
	default:
		return ""
	}
}

func spSecurityModeString(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "spairport_security_mode_")
	switch s {
	case "", "none":
		if s == "none" {
			return "Open"
		}
		return ""
	case "wep":
		return "WEP"
	case "wpa_personal":
		return "WPA Personal"
	case "wpa2_personal_mixed", "wpa_personal_mixed":
		return "WPA/WPA2 Personal"
	case "wpa2_personal":
		return "WPA2 Personal"
	case "wpa3_personal":
		return "WPA3 Personal"
	case "wpa3_transition":
		return "WPA2/WPA3 Transition"
	case "wpa_enterprise":
		return "WPA Enterprise"
	case "wpa2_enterprise_mixed", "wpa_enterprise_mixed":
		return "WPA/WPA2 Enterprise"
	case "wpa2_enterprise":
		return "WPA2 Enterprise"
	case "wpa3_enterprise":
		return "WPA3 Enterprise"
	case "owe":
		return "OWE (Enhanced Open)"
	case "owe_transition":
		return "OWE Transition"
	default:
		return raw
	}
}

// ParseMacOSSPProfiler parses `system_profiler SPAirPortDataType -json` output cleanly.
func ParseMacOSSPProfiler(data []byte, targetIface string, ts time.Time) (network.WirelessMetrics, error) {
	const src = "system_profiler"
	var root struct {
		SPAirPortDataType []struct {
			Interfaces []struct {
				Name               string `json:"_name"`
				Status             string `json:"spairport_status_information"`
				CurrentNetworkInfo *struct {
					Name         string `json:"_name"`
					BSSID        string `json:"spairport_network_bssid"`
					PHYMode      string `json:"spairport_network_phymode"`
					SecurityMode string `json:"spairport_security_mode"`
					Channel      string `json:"spairport_network_channel"`
					SignalNoise  string `json:"spairport_signal_noise"`
					TransmitRate any    `json:"spairport_network_rate"`
				} `json:"spairport_current_network_information"`
			} `json:"spairport_airport_interfaces"`
		} `json:"SPAirPortDataType"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		return missingMacWireless(targetIface, src, network.StatusError, err.Error(), ts), err
	}

	for _, entry := range root.SPAirPortDataType {
		for _, ifi := range entry.Interfaces {
			if targetIface != "" && ifi.Name != targetIface {
				continue
			}
			wm := missingMacWireless(ifi.Name, src, network.StatusUnavailable, "not associated", ts)
			wm.PowerOn = !strings.Contains(strings.ToLower(ifi.Status), "off")
			cur := ifi.CurrentNetworkInfo
			if cur == nil {
				return wm, nil
			}
			wm.Associated = true
			if cur.Name != "" && !strings.EqualFold(cur.Name, "<redacted>") {
				wm.SSID = network.OKString(cur.Name, src, ts)
			} else if strings.EqualFold(cur.Name, "<redacted>") {
				wm.SSID = network.MissingString(src, network.StatusPermissionDenied, locationDeniedHint, ts)
			}
			if cur.BSSID != "" && !strings.EqualFold(cur.BSSID, "<redacted>") {
				wm.BSSID = network.OKString(strings.ToLower(cur.BSSID), src, ts)
			} else {
				wm.BSSID = network.MissingString(src, network.StatusPermissionDenied, locationDeniedHint, ts)
			}
			if cur.PHYMode != "" {
				wm.Standard = network.OKString(cur.PHYMode, src, ts)
			}
			if secStr := spSecurityModeString(cur.SecurityMode); secStr != "" {
				wm.Security = network.OKString(secStr, src, ts)
			} else {
				wm.Security = network.MissingString(src, network.StatusUnavailable, "security protocol unavailable", ts)
			}
			// Format: "-54 dBm / -92 dBm"
			if cur.SignalNoise != "" {
				parts := strings.Split(cur.SignalNoise, "/")
				if len(parts) >= 1 {
					if rssi, err := parseLeadingInt(parts[0]); err == nil && rssi < 0 {
						wm.RSSI = network.OKInt(rssi, "dBm", src, ts)
					}
				}
				if len(parts) >= 2 {
					if noise, err := parseLeadingInt(parts[1]); err == nil && noise < 0 {
						wm.NoiseFloor = network.OKInt(noise, "dBm", src, ts)
						if wm.RSSI.Status.IsAvailable() {
							wm.SNR = network.OKInt(wm.RSSI.Value-noise, "dB", src, ts)
						}
					}
				}
			}
			// Format: "44 (5 GHz, 80 MHz)"
			if cur.Channel != "" {
				if ch, err := parseLeadingInt(cur.Channel); err == nil && ch > 0 {
					wm.Channel = network.OKInt(ch, "", src, ts)
				}
				lowerCh := strings.ToLower(cur.Channel)
				switch {
				case strings.Contains(lowerCh, "2.4"):
					wm.Band = network.OKString("2.4 GHz", src, ts)
				case strings.Contains(lowerCh, "5 ghz"):
					wm.Band = network.OKString("5 GHz", src, ts)
				case strings.Contains(lowerCh, "6 ghz"):
					wm.Band = network.OKString("6 GHz", src, ts)
				}
				for _, w := range []int{320, 160, 80, 40, 20} {
					if strings.Contains(lowerCh, fmt.Sprintf("%d mhz", w)) {
						wm.ChannelWidthMHz = network.OKInt(w, "MHz", src, ts)
						break
					}
				}
			}
			if cur.TransmitRate != nil {
				switch v := cur.TransmitRate.(type) {
				case float64:
					if v > 0 {
						wm.TxRateMbps = network.OKFloat(v, "Mbps", src, ts)
					}
				case string:
					if r, err := parseLeadingInt(v); err == nil && r > 0 {
						wm.TxRateMbps = network.OKFloat(float64(r), "Mbps", src, ts)
					}
				}
			}
			return wm, nil
		}
	}
	return missingMacWireless(targetIface, src, network.StatusUnsupported, "no AirPort/Wi-Fi interface matched", ts), nil
}

func parseLeadingInt(s string) (int, error) {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty")
	}
	token := strings.TrimSuffix(fields[0], ",")
	return strconv.Atoi(token)
}

func missingMacWireless(iface, src string, status network.MetricStatus, reason string, ts time.Time) network.WirelessMetrics {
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

// ParseMacOSARP parses macOS `arp -n <gw>` output (handling single-digit hex octets like a4:2b:8c:1:2:f)
// and ignores `(incomplete)` entries.
func ParseMacOSARP(out, gatewayIP string) (mac string, found bool) {
	wantIP := net.ParseIP(strings.TrimSpace(gatewayIP))
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.Contains(line, "(incomplete)") {
			continue
		}
		if wantIP != nil {
			// Expected format: "? (192.168.1.1) at a4:2b:8c:1:2:f on en0 ifscope [ethernet]"
			if start := strings.IndexByte(line, '('); start >= 0 {
				if end := strings.IndexByte(line[start+1:], ')'); end > 0 {
					ipStr := line[start+1 : start+1+end]
					lineIP := net.ParseIP(strings.TrimSpace(ipStr))
					if lineIP == nil || !lineIP.Equal(wantIP) {
						continue
					}
				}
			}
		}
		atIdx := strings.Index(line, " at ")
		if atIdx < 0 {
			continue
		}
		rest := strings.TrimSpace(line[atIdx+4:])
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		if norm, b, ok := oui.NormalizeMAC(fields[0]); ok && b != [6]byte{} {
			return norm, true
		}
	}
	return "", false
}

// ChannelToFreqMHz converts a standard 2.4 / 5 GHz channel and band string to MHz if needed.
func ChannelToFreqMHz(channel int, band string) int {
	if channel <= 0 {
		return 0
	}
	switch band {
	case "2.4 GHz":
		if channel == 14 {
			return 2484
		}
		if channel >= 1 && channel <= 13 {
			return 2407 + channel*5
		}
	case "5 GHz":
		return 5000 + channel*5
	case "6 GHz":
		return 5950 + channel*5
	}
	if ch := platform.FreqToChannel(5000 + channel*5); ch == channel && channel >= 32 {
		return 5000 + channel*5
	}
	return 0
}
