package linux

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/oui"
	"github.com/Jamels/netwatch/internal/platform"
)

const (
	rtfUp      = 0x1
	rtfGateway = 0x2
)

type routeCandidate struct {
	iface   string
	gateway string
	metric  int
	hasGW   bool
}

// ParseProcNetRoute parses Linux /proc/net/route to find the lowest-metric default route.
func ParseProcNetRoute(r io.Reader) (iface string, gateway string, found bool, err error) {
	scanner := bufio.NewScanner(r)
	first := true
	var best *routeCandidate

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			if strings.HasPrefix(line, "Iface") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		dev := fields[0]
		dest := fields[1]
		gwHex := fields[2]
		flagsVal, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flagsVal&rtfUp == 0 {
			continue
		}
		mask := fields[7]
		if dest != "00000000" || mask != "00000000" {
			continue
		}
		metric, _ := strconv.Atoi(fields[6])
		gwIP, hasGW, err := parseProcIPv4Hex(gwHex)
		if err != nil {
			continue
		}
		if flagsVal&rtfGateway == 0 && gwHex == "00000000" {
			hasGW = false
			gwIP = ""
		}
		cand := &routeCandidate{
			iface:   dev,
			gateway: gwIP,
			metric:  metric,
			hasGW:   hasGW,
		}
		if best == nil || cand.metric < best.metric || (cand.metric == best.metric && cand.hasGW && !best.hasGW) {
			best = cand
		}
	}
	if err := scanner.Err(); err != nil {
		return "", "", false, err
	}
	if best == nil {
		return "", "", false, nil
	}
	return best.iface, best.gateway, true, nil
}

func parseProcIPv4Hex(h string) (string, bool, error) {
	if len(h) != 8 {
		return "", false, fmt.Errorf("invalid ipv4 hex %q", h)
	}
	v, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return "", false, err
	}
	if v == 0 {
		return "", false, nil
	}
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], uint32(v))
	return net.IPv4(b[0], b[1], b[2], b[3]).String(), true, nil
}

// ParseProcNetIPv6Route parses Linux /proc/net/ipv6_route for a default ::/0 route.
func ParseProcNetIPv6Route(r io.Reader) (iface string, gateway string, found bool, err error) {
	scanner := bufio.NewScanner(r)
	bestMetric := int(^uint(0) >> 1)
	var bestIface, bestGW string
	hasBest := false

	for scanner.Scan() {
		fields := strings.Fields(strings.TrimSpace(scanner.Text()))
		if len(fields) < 10 {
			continue
		}
		dest := fields[0]
		destPrefix := fields[1]
		nextHop := fields[4]
		metricHex := fields[5]
		flagsHex := fields[8]
		dev := fields[9]
		if dest != "00000000000000000000000000000000" || destPrefix != "00" {
			continue
		}
		flagsVal, err := strconv.ParseUint(flagsHex, 16, 32)
		if err != nil || flagsVal&rtfUp == 0 {
			continue
		}
		metric64, _ := strconv.ParseUint(metricHex, 16, 32)
		metric := int(metric64)
		gw := ""
		if nextHop != "00000000000000000000000000000000" {
			raw, err := hex.DecodeString(nextHop)
			if err == nil && len(raw) == 16 {
				gw = net.IP(raw).String()
			}
		}
		if !hasBest || metric < bestMetric {
			hasBest = true
			bestMetric = metric
			bestIface = dev
			bestGW = gw
		}
	}
	if err := scanner.Err(); err != nil {
		return "", "", false, err
	}
	return bestIface, bestGW, hasBest, nil
}

var (
	reConnectedBSSID = regexp.MustCompile(`(?i)Connected to ([0-9a-f:]{17})`)
	reFreq           = regexp.MustCompile(`freq:\s*([0-9]+(?:\.[0-9]+)?)`)
	reSignal         = regexp.MustCompile(`signal:\s*(-?[0-9]+)\s*dBm`)
	reBitrate        = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)\s*MBit/s`)
	reWidth          = regexp.MustCompile(`width:\s*([0-9]+)\s*MHz`)
	reChannel        = regexp.MustCompile(`channel\s+([0-9]+)\s*\(([0-9]+)\s*MHz\)`)
	reNoise          = regexp.MustCompile(`noise:\s*(-?[0-9]+)\s*dBm`)
)

// ParseIWLink parses the output of `iw dev <iface> link`.
func ParseIWLink(out string, iface string, ts time.Time) network.WirelessMetrics {
	const src = "iw-link"
	wm := network.WirelessMetrics{
		Interface:         network.OKString(iface, src, ts),
		PowerOn:           true,
		SSID:              network.MissingString(src, network.StatusUnavailable, "not associated", ts),
		BSSID:             network.MissingString(src, network.StatusUnavailable, "not associated", ts),
		BSSIDVendor:       network.MissingString(oui.SourceName, network.StatusUnavailable, "BSSID unavailable", ts),
		APAlias:           network.MissingString("manual", network.StatusUnavailable, "no manual AP alias", ts),
		Security:          network.MissingString(src, network.StatusUnavailable, "security protocol not exposed by iw link", ts),
		RSSI:              network.MissingInt("dBm", src, network.StatusUnavailable, "not associated", ts),
		NoiseFloor:        network.MissingInt("dBm", src, network.StatusUnsupported, "noise floor unavailable from iw link", ts),
		SNR:               network.MissingInt("dB", src, network.StatusUnsupported, "requires noise floor", ts),
		FrequencyMHz:      network.MissingInt("MHz", src, network.StatusUnavailable, "not associated", ts),
		Band:              network.MissingString(src, network.StatusUnavailable, "not associated", ts),
		Channel:           network.MissingInt("", src, network.StatusUnavailable, "not associated", ts),
		ChannelWidthMHz:   network.MissingInt("MHz", src, network.StatusUnsupported, "channel width not exposed by iw link", ts),
		TxRateMbps:        network.MissingFloat("Mbps", src, network.StatusUnavailable, "not associated", ts),
		RxRateMbps:        network.MissingFloat("Mbps", src, network.StatusUnavailable, "not associated", ts),
		Standard:          network.MissingString(src, network.StatusUnsupported, "wireless standard not reported", ts),
		NearbyAPCount:     network.MissingInt("aps", src, network.StatusUnavailable, "nearby scan disabled", ts),
		ChannelCongestion: network.MissingString(src, network.StatusUnavailable, "nearby scan disabled", ts),
	}

	if strings.Contains(out, "Not connected.") || strings.TrimSpace(out) == "" {
		wm.Associated = false
		return wm
	}

	lines := strings.Split(out, "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if m := reConnectedBSSID.FindStringSubmatch(line); len(m) == 2 {
			wm.Associated = true
			wm.BSSID = network.OKString(strings.ToLower(m[1]), src, ts)
			continue
		}
		if strings.HasPrefix(line, "SSID:") {
			ssid := strings.TrimSpace(strings.TrimPrefix(line, "SSID:"))
			if ssid != "" {
				wm.SSID = network.OKString(ssid, src, ts)
			}
			continue
		}
		if m := reFreq.FindStringSubmatch(line); len(m) == 2 {
			if f, err := strconv.ParseFloat(m[1], 64); err == nil && f > 0 {
				mhz := int(f)
				wm.FrequencyMHz = network.OKInt(mhz, "MHz", src, ts)
				if ch := platform.FreqToChannel(mhz); ch > 0 {
					wm.Channel = network.OKInt(ch, "", src, ts)
				}
				if band := platform.FreqToBand(mhz); band != "" {
					wm.Band = network.OKString(band, src, ts)
				}
			}
			continue
		}
		if m := reSignal.FindStringSubmatch(line); len(m) == 2 {
			if rssi, err := strconv.Atoi(m[1]); err == nil {
				wm.RSSI = network.OKInt(rssi, "dBm", src, ts)
			}
			continue
		}
		if strings.HasPrefix(line, "tx bitrate:") {
			if m := reBitrate.FindStringSubmatch(line); len(m) == 2 {
				if rate, err := strconv.ParseFloat(m[1], 64); err == nil {
					wm.TxRateMbps = network.OKFloat(rate, "Mbps", src, ts)
				}
			}
			if std := detectIWStandard(line); std != "" {
				wm.Standard = network.OKString(std, src, ts)
			}
			if w := detectIWWidth(line); w > 0 {
				wm.ChannelWidthMHz = network.OKInt(w, "MHz", src, ts)
			}
			continue
		}
		if strings.HasPrefix(line, "rx bitrate:") {
			if m := reBitrate.FindStringSubmatch(line); len(m) == 2 {
				if rate, err := strconv.ParseFloat(m[1], 64); err == nil {
					wm.RxRateMbps = network.OKFloat(rate, "Mbps", src, ts)
				}
			}
			if !wm.Standard.Status.IsAvailable() {
				if std := detectIWStandard(line); std != "" {
					wm.Standard = network.OKString(std, src, ts)
				}
			}
			if !wm.ChannelWidthMHz.Status.IsAvailable() {
				if w := detectIWWidth(line); w > 0 {
					wm.ChannelWidthMHz = network.OKInt(w, "MHz", src, ts)
				}
			}
		}
	}
	return wm
}

func detectIWStandard(line string) string {
	switch {
	case strings.Contains(line, "EHT-MCS"):
		return "802.11be (Wi-Fi 7)"
	case strings.Contains(line, "HE-MCS"):
		return "802.11ax (Wi-Fi 6)"
	case strings.Contains(line, "VHT-MCS"):
		return "802.11ac (Wi-Fi 5)"
	case strings.Contains(line, "MCS"):
		return "802.11n (Wi-Fi 4)"
	default:
		return ""
	}
}

func detectIWWidth(line string) int {
	for _, w := range []int{320, 160, 80, 40, 20} {
		if strings.Contains(line, fmt.Sprintf("%dMHz", w)) {
			return w
		}
	}
	return 0
}

// ParseIWInfo extracts channel width from `iw dev <iface> info`.
func ParseIWInfo(out string) (channel int, freqMHz int, widthMHz int) {
	if m := reChannel.FindStringSubmatch(out); len(m) == 3 {
		channel, _ = strconv.Atoi(m[1])
		freqMHz, _ = strconv.Atoi(m[2])
	}
	if m := reWidth.FindStringSubmatch(out); len(m) == 2 {
		widthMHz, _ = strconv.Atoi(m[1])
	}
	return channel, freqMHz, widthMHz
}

// ParseIWSurvey extracts noise floor (dBm) for the active frequency from `iw dev <iface> survey dump`.
func ParseIWSurvey(out string, activeFreq int) (noiseDBm int, ok bool) {
	blocks := strings.Split(out, "Survey data from")
	var fallbackNoise int
	var hasFallback bool

	for _, blk := range blocks {
		if strings.TrimSpace(blk) == "" {
			continue
		}
		var blkFreq int
		if m := regexp.MustCompile(`frequency:\s*([0-9]+)\s*MHz`).FindStringSubmatch(blk); len(m) == 2 {
			blkFreq, _ = strconv.Atoi(m[1])
		}
		nm := reNoise.FindStringSubmatch(blk)
		if len(nm) != 2 {
			continue
		}
		noise, err := strconv.Atoi(nm[1])
		if err != nil || noise == 0 {
			continue
		}
		if activeFreq > 0 && blkFreq == activeFreq {
			return noise, true
		}
		if strings.Contains(blk, "[in use]") {
			return noise, true
		}
		if !hasFallback {
			fallbackNoise = noise
			hasFallback = true
		}
	}
	return fallbackNoise, hasFallback && activeFreq == 0
}

var reScanBSS = regexp.MustCompile(`^BSS\s+([0-9a-fA-F:]{17})`)

// ParseIWScanDump parses `iw dev <iface> scan dump` into NearbyAP entries.
func ParseIWScanDump(out string) []network.NearbyAP {
	var aps []network.NearbyAP
	var cur *network.NearbyAP

	flush := func() {
		if cur != nil && cur.BSSID != "" {
			if cur.Channel == 0 && cur.FrequencyMHz > 0 {
				cur.Channel = platform.FreqToChannel(cur.FrequencyMHz)
			}
			if cur.Band == "" && cur.FrequencyMHz > 0 {
				cur.Band = platform.FreqToBand(cur.FrequencyMHz)
			}
			aps = append(aps, *cur)
		}
		cur = nil
	}

	for _, rawLine := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if m := reScanBSS.FindStringSubmatch(trimmed); len(m) == 2 {
			flush()
			cur = &network.NearbyAP{
				BSSID: strings.ToLower(m[1]),
			}
			continue
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(trimmed, "freq:") {
			if m := reFreq.FindStringSubmatch(trimmed); len(m) == 2 {
				if f, err := strconv.ParseFloat(m[1], 64); err == nil {
					cur.FrequencyMHz = int(f)
				}
			}
		} else if strings.HasPrefix(trimmed, "signal:") {
			if m := regexp.MustCompile(`signal:\s*(-?[0-9]+)(?:\.[0-9]+)?\s*dBm`).FindStringSubmatch(trimmed); len(m) == 2 {
				cur.RSSI, _ = strconv.Atoi(m[1])
			}
		} else if strings.HasPrefix(trimmed, "SSID:") {
			cur.SSID = strings.TrimSpace(strings.TrimPrefix(trimmed, "SSID:"))
		} else if strings.HasPrefix(trimmed, "* primary channel:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "* primary channel:"))
			cur.Channel, _ = strconv.Atoi(val)
		} else if strings.HasPrefix(trimmed, "* channel width:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "* channel width:"))
			switch {
			case strings.Contains(val, "320"):
				cur.ChannelWidthMHz = 320
			case strings.Contains(val, "160"):
				cur.ChannelWidthMHz = 160
			case strings.Contains(val, "80"):
				cur.ChannelWidthMHz = 80
			case strings.Contains(val, "40"):
				cur.ChannelWidthMHz = 40
			case strings.Contains(val, "20"):
				cur.ChannelWidthMHz = 20
			}
		} else if strings.Contains(trimmed, "HE capabilities:") {
			cur.Standard = "802.11ax (Wi-Fi 6)"
		} else if strings.Contains(trimmed, "VHT capabilities:") && cur.Standard == "" {
			cur.Standard = "802.11ac (Wi-Fi 5)"
		} else if strings.Contains(trimmed, "HT capabilities:") && cur.Standard == "" {
			cur.Standard = "802.11n (Wi-Fi 4)"
		}
	}
	flush()
	return aps
}

// ParseProcNetARP parses Linux /proc/net/arp and resolves the gateway MAC for gatewayIP.
// Prefers exact (IP, iface) matches over IP-only matches and ignores incomplete (0x0) or zeroed MAC entries.
func ParseProcNetARP(r io.Reader, gatewayIP, iface string) (mac string, found bool, err error) {
	wantIP := net.ParseIP(strings.TrimSpace(gatewayIP))
	if wantIP == nil {
		return "", false, nil
	}
	wantStr := wantIP.String()
	wantIface := strings.TrimSpace(iface)

	scanner := bufio.NewScanner(r)
	first := true
	fallbackMAC := ""

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			if strings.HasPrefix(line, "IP address") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil || ip.String() != wantStr {
			continue
		}
		flagsVal, err := strconv.ParseUint(strings.TrimPrefix(fields[2], "0x"), 16, 32)
		if err == nil && flagsVal == 0 {
			continue // incomplete ARP entry
		}
		normMAC, b, ok := oui.NormalizeMAC(fields[3])
		if !ok || b == [6]byte{} {
			continue
		}
		dev := fields[5]
		if wantIface != "" && dev == wantIface {
			return normMAC, true, nil
		}
		if fallbackMAC == "" {
			fallbackMAC = normMAC
		}
	}
	if err := scanner.Err(); err != nil {
		return "", false, err
	}
	if fallbackMAC != "" {
		return fallbackMAC, true, nil
	}
	return "", false, nil
}

// ParseIPNeigh extracts a neighbor link-layer MAC from `ip neigh show <gw>` output (including IPv6 NDP).
func ParseIPNeigh(out, gatewayIP string) (mac string, found bool) {
	wantIP := net.ParseIP(strings.TrimSpace(gatewayIP))
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if wantIP != nil {
			lineIP := net.ParseIP(fields[0])
			if lineIP == nil || !lineIP.Equal(wantIP) {
				continue
			}
		}
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "lladdr" {
				if norm, b, ok := oui.NormalizeMAC(fields[i+1]); ok && b != [6]byte{} {
					return norm, true
				}
			}
		}
	}
	return "", false
}

// ParseIWScanSecurity extracts the security protocol string for targetBSSID from `iw dev <iface> scan dump`.
func ParseIWScanSecurity(scanOut, targetBSSID string) (security string, found bool) {
	wantBSSID, _, ok := oui.NormalizeMAC(targetBSSID)
	if !ok {
		return "", false
	}

	inTarget := false
	matched := false
	hasPrivacy := false
	hasRSN := false
	hasWPA := false
	hasSAE := false
	hasPSK := false
	has8021X := false
	hasOWE := false
	section := "" // "", "RSN", "WPA"

	classify := func() (string, bool) {
		if !matched {
			return "", false
		}
		switch {
		case hasSAE && hasPSK:
			return "WPA2/WPA3 Transition", true
		case hasSAE:
			return "WPA3 Personal", true
		case hasOWE:
			return "OWE (Enhanced Open)", true
		case has8021X:
			if hasRSN {
				return "WPA2 Enterprise", true
			}
			return "WPA Enterprise", true
		case hasPSK:
			if hasRSN && hasWPA {
				return "WPA/WPA2 Personal", true
			}
			if hasRSN {
				return "WPA2 Personal", true
			}
			return "WPA Personal", true
		case hasRSN:
			return "WPA2", true
		case hasWPA:
			return "WPA", true
		case hasPrivacy:
			return "WEP", true
		default:
			return "Open", true
		}
	}

	for _, rawLine := range strings.Split(scanOut, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if m := reScanBSS.FindStringSubmatch(trimmed); len(m) == 2 {
			if matched {
				return classify()
			}
			norm, _, kok := oui.NormalizeMAC(m[1])
			inTarget = kok && norm == wantBSSID
			if inTarget {
				matched = true
			}
			hasPrivacy, hasRSN, hasWPA, hasSAE, hasPSK, has8021X, hasOWE = false, false, false, false, false, false, false
			section = ""
			continue
		}
		if !inTarget {
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "capability:") && strings.Contains(trimmed, "Privacy"):
			hasPrivacy = true
		case strings.HasPrefix(trimmed, "RSN:"):
			hasRSN = true
			section = "RSN"
		case strings.HasPrefix(trimmed, "WPA:"):
			hasWPA = true
			section = "WPA"
		case strings.Contains(trimmed, "Authentication suites:") && (section == "RSN" || section == "WPA"):
			suites := strings.ToUpper(trimmed)
			if strings.Contains(suites, "SAE") {
				hasSAE = true
			}
			if strings.Contains(suites, "PSK") {
				hasPSK = true
			}
			if strings.Contains(suites, "IEEE 802.1X") || strings.Contains(suites, "802.1X") {
				has8021X = true
			}
			if strings.Contains(suites, "OWE") {
				hasOWE = true
			}
		case strings.HasPrefix(trimmed, "*"):
			// remain inside current section
		default:
			if !strings.HasPrefix(trimmed, "\t*") {
				section = ""
			}
		}
	}
	return classify()
}

