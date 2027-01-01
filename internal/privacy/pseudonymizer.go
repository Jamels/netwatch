package privacy

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"

	"github.com/Jamels/netwatch/internal/network"
)

// Pseudonymizer deterministically maps sensitive network identifiers to
// session-local pseudonyms when raw identifiers are disabled.
type Pseudonymizer struct {
	mu      sync.Mutex
	raw     bool
	maps    map[string]map[string]string
	counter map[string]int
}

// NewPseudonymizer creates a Pseudonymizer. When rawIdentifiers is false (the default),
// sensitive identifiers are replaced with deterministic session-local pseudonyms.
func NewPseudonymizer(rawIdentifiers bool) *Pseudonymizer {
	return &Pseudonymizer{
		raw:     rawIdentifiers,
		maps:    make(map[string]map[string]string),
		counter: make(map[string]int),
	}
}

// Raw reports whether raw identifiers are permitted.
func (p *Pseudonymizer) Raw() bool {
	if p == nil {
		return false
	}
	return p.raw
}

func (p *Pseudonymizer) mapValue(kind, prefix, rawVal string, normalize func(string) string) string {
	clean := SanitizeTerminal(strings.TrimSpace(rawVal))
	if clean == "" {
		return ""
	}
	if p != nil && p.raw {
		return clean
	}
	if p == nil {
		return prefix + "-XX"
	}
	key := clean
	if normalize != nil {
		key = normalize(clean)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.maps[kind]
	if !ok {
		m = make(map[string]string)
		p.maps[kind] = m
	}
	if existing, found := m[key]; found {
		return existing
	}
	p.counter[kind]++
	pseudo := fmt.Sprintf("%s-%02d", prefix, p.counter[kind])
	m[key] = pseudo
	return pseudo
}

func normalizeLower(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func normalizeIP(s string) string {
	if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
		return ip.String()
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// BSSID returns raw BSSID or AP-01, AP-02, ...
func (p *Pseudonymizer) BSSID(bssid string) string {
	return p.mapValue("bssid", "AP", bssid, normalizeLower)
}

// SSID returns raw SSID or NET-01, NET-02, ...
func (p *Pseudonymizer) SSID(ssid string) string {
	return p.mapValue("ssid", "NET", ssid, nil)
}

// MAC returns raw MAC or MAC-01, MAC-02, ...
func (p *Pseudonymizer) MAC(mac string) string {
	return p.mapValue("mac", "MAC", mac, normalizeLower)
}

// GatewayIP returns raw gateway IP or GW-01, GW-02, ...
func (p *Pseudonymizer) GatewayIP(ip string) string {
	return p.mapValue("gw_ip", "GW", ip, normalizeIP)
}

// LocalIP returns raw local IP or LOCAL-IP-01, ...
func (p *Pseudonymizer) LocalIP(ip string) string {
	return p.mapValue("local_ip", "LOCAL-IP", ip, normalizeIP)
}

// PublicIP returns raw public IP or PUB-IP-01, ...
func (p *Pseudonymizer) PublicIP(ip string) string {
	return p.mapValue("pub_ip", "PUB-IP", ip, normalizeIP)
}

// Hostname returns raw hostname or HOST-01, ...
func (p *Pseudonymizer) Hostname(host string) string {
	return p.mapValue("host", "HOST", host, normalizeLower)
}

var (
	macRegexp  = regexp.MustCompile(`(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`)
	urlRegexp  = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s<>"']+`)
	ipv6Regexp = regexp.MustCompile(`(?i)[0-9a-f:.]*:[0-9a-f:.]+(?:%[a-z0-9_.-]+)?`)
	hostRegexp = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*\b`)
	ipv4Regexp = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

// RedactText replaces embedded MAC addresses and IPv4 addresses in diagnostic strings
// unless raw identifiers are enabled.
func (p *Pseudonymizer) RedactText(s string) string {
	clean := SanitizeTerminal(s)
	if p != nil && p.raw {
		return clean
	}
	out := urlRegexp.ReplaceAllString(clean, "[URL redacted]")
	out = macRegexp.ReplaceAllStringFunc(out, func(match string) string {
		return p.MAC(match)
	})
	out = ipv6Regexp.ReplaceAllStringFunc(out, func(match string) string {
		candidate := strings.SplitN(match, "%", 2)[0]
		if ip := net.ParseIP(candidate); ip != nil {
			if ip.IsLoopback() {
				return match
			}
			if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
				return p.LocalIP(match)
			}
			return p.PublicIP(match)
		}
		return match
	})
	out = ipv4Regexp.ReplaceAllStringFunc(out, func(match string) string {
		ip := net.ParseIP(match)
		if ip == nil {
			return match
		}
		if ip.IsLoopback() {
			return match
		}
		if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return p.LocalIP(match)
		}
		return p.PublicIP(match)
	})
	return hostRegexp.ReplaceAllStringFunc(out, p.Hostname)
}

// SanitizeSampleStrings cleans untrusted strings (ANSI/OSC/bidi) for local live display
// WITHOUT pseudonymizing SSIDs, BSSIDs, or IPs. Saved recordings must still pass through SanitizeSample.
func SanitizeSampleStrings(s *network.Sample) {
	if s == nil {
		return
	}
	s.InterfaceName = SanitizeTerminal(s.InterfaceName)
	s.MarkerLabel = SanitizeTerminal(s.MarkerLabel)
	s.Wireless.Interface.Value = SanitizeTerminal(s.Wireless.Interface.Value)
	s.Wireless.SSID.Value = SanitizeTerminal(s.Wireless.SSID.Value)
	s.Wireless.SSID.Reason = SanitizeTerminal(s.Wireless.SSID.Reason)
	s.Wireless.BSSID.Value = SanitizeTerminal(s.Wireless.BSSID.Value)
	s.Wireless.BSSID.Reason = SanitizeTerminal(s.Wireless.BSSID.Reason)
	s.Wireless.BSSIDVendor.Value = SanitizeTerminal(s.Wireless.BSSIDVendor.Value)
	s.Wireless.BSSIDVendor.Reason = SanitizeTerminal(s.Wireless.BSSIDVendor.Reason)
	s.Wireless.APAlias.Value = SanitizeTerminal(s.Wireless.APAlias.Value)
	s.Wireless.Security.Value = SanitizeTerminal(s.Wireless.Security.Value)
	s.Wireless.Security.Reason = SanitizeTerminal(s.Wireless.Security.Reason)
	s.Wireless.Band.Value = SanitizeTerminal(s.Wireless.Band.Value)
	s.Wireless.Standard.Value = SanitizeTerminal(s.Wireless.Standard.Value)
	for i := range s.Wireless.NearbyAPs {
		s.Wireless.NearbyAPs[i].SSID = SanitizeTerminal(s.Wireless.NearbyAPs[i].SSID)
		s.Wireless.NearbyAPs[i].BSSID = SanitizeTerminal(s.Wireless.NearbyAPs[i].BSSID)
	}
	s.Perf.ActiveInterface.Value = SanitizeTerminal(s.Perf.ActiveInterface.Value)
	s.Perf.GatewayIP.Value = SanitizeTerminal(s.Perf.GatewayIP.Value)
	s.Perf.GatewayMAC.Value = SanitizeTerminal(s.Perf.GatewayMAC.Value)
	s.Perf.GatewayMAC.Reason = SanitizeTerminal(s.Perf.GatewayMAC.Reason)
	s.Perf.RouterVendor.Value = SanitizeTerminal(s.Perf.RouterVendor.Value)
	s.Perf.RouterVendor.Reason = SanitizeTerminal(s.Perf.RouterVendor.Reason)
	s.Perf.RouterModel.Value = SanitizeTerminal(s.Perf.RouterModel.Value)
	s.Perf.RouterModel.Reason = SanitizeTerminal(s.Perf.RouterModel.Reason)
	s.Perf.RouterAlias.Value = SanitizeTerminal(s.Perf.RouterAlias.Value)
	s.Perf.TopologyNote = SanitizeTerminal(s.Perf.TopologyNote)
	s.Perf.PublicIP.Value = SanitizeTerminal(s.Perf.PublicIP.Value)
	s.Perf.GatewayRTT.Reason = SanitizeTerminal(s.Perf.GatewayRTT.Reason)
	s.Perf.ExternalRTT.Reason = SanitizeTerminal(s.Perf.ExternalRTT.Reason)
	s.Perf.DNSRTT.Reason = SanitizeTerminal(s.Perf.DNSRTT.Reason)
	s.Perf.PublicIP.Reason = SanitizeTerminal(s.Perf.PublicIP.Reason)
	s.Perf.IperfThroughputMbps.Reason = SanitizeTerminal(s.Perf.IperfThroughputMbps.Reason)
}

// SanitizeSample transforms a Sample in-place so raw identifiers are never leaked
// or persisted when raw mode is disabled.
func (p *Pseudonymizer) SanitizeSample(s *network.Sample) {
	if s == nil {
		return
	}
	s.RawIdentifiers = p.Raw()
	s.InterfaceName = SanitizeTerminal(s.InterfaceName)
	s.MarkerLabel = SanitizeTerminal(s.MarkerLabel)
	s.Wireless.Interface.Value = SanitizeTerminal(s.Wireless.Interface.Value)

	if s.Wireless.SSID.Status.IsAvailable() && s.Wireless.SSID.Value != "" {
		s.Wireless.SSID.Value = p.SSID(s.Wireless.SSID.Value)
	} else {
		s.Wireless.SSID.Reason = p.RedactText(s.Wireless.SSID.Reason)
	}

	if s.Wireless.BSSID.Status.IsAvailable() && s.Wireless.BSSID.Value != "" {
		s.Wireless.BSSID.Value = p.BSSID(s.Wireless.BSSID.Value)
	} else {
		s.Wireless.BSSID.Reason = p.RedactText(s.Wireless.BSSID.Reason)
	}

	s.Wireless.Security.Value = SanitizeTerminal(s.Wireless.Security.Value)
	s.Wireless.Security.Reason = p.RedactText(s.Wireless.Security.Reason)
	s.Wireless.BSSIDVendor.Value = p.RedactText(s.Wireless.BSSIDVendor.Value)
	s.Wireless.BSSIDVendor.Reason = p.RedactText(s.Wireless.BSSIDVendor.Reason)
	if !p.Raw() {
		// Suppress raw manual aliases in redacted recordings unless explicitly opted in;
		// user aliases often reflect personal room/owner/network names.
		s.Wireless.APAlias.Value = ""
		if s.Wireless.APAlias.Status.IsAvailable() {
			s.Wireless.APAlias.Status = network.StatusUnavailable
			s.Wireless.APAlias.Reason = "redacted unless --raw-identifiers"
		}
	} else {
		s.Wireless.APAlias.Value = SanitizeTerminal(s.Wireless.APAlias.Value)
	}

	for i := range s.Wireless.NearbyAPs {
		if s.Wireless.NearbyAPs[i].SSID != "" {
			s.Wireless.NearbyAPs[i].SSID = p.SSID(s.Wireless.NearbyAPs[i].SSID)
		}
		if s.Wireless.NearbyAPs[i].BSSID != "" {
			s.Wireless.NearbyAPs[i].BSSID = p.BSSID(s.Wireless.NearbyAPs[i].BSSID)
		}
	}

	if s.Perf.ActiveInterface.Status.IsAvailable() {
		s.Perf.ActiveInterface.Value = SanitizeTerminal(s.Perf.ActiveInterface.Value)
	}
	if s.Perf.GatewayIP.Status.IsAvailable() && s.Perf.GatewayIP.Value != "" {
		s.Perf.GatewayIP.Value = p.GatewayIP(s.Perf.GatewayIP.Value)
	}
	if s.Perf.GatewayMAC.Status.IsAvailable() && s.Perf.GatewayMAC.Value != "" {
		s.Perf.GatewayMAC.Value = p.MAC(s.Perf.GatewayMAC.Value)
	} else {
		s.Perf.GatewayMAC.Reason = p.RedactText(s.Perf.GatewayMAC.Reason)
	}
	s.Perf.RouterVendor.Value = p.RedactText(s.Perf.RouterVendor.Value)
	s.Perf.RouterVendor.Reason = p.RedactText(s.Perf.RouterVendor.Reason)
	s.Perf.RouterModel.Value = p.RedactText(s.Perf.RouterModel.Value)
	s.Perf.RouterModel.Reason = p.RedactText(s.Perf.RouterModel.Reason)
	s.Perf.TopologyNote = p.RedactText(s.Perf.TopologyNote)
	if !p.Raw() {
		s.Perf.RouterAlias.Value = ""
		if s.Perf.RouterAlias.Status.IsAvailable() {
			s.Perf.RouterAlias.Status = network.StatusUnavailable
			s.Perf.RouterAlias.Reason = "redacted unless --raw-identifiers"
		}
	} else {
		s.Perf.RouterAlias.Value = SanitizeTerminal(s.Perf.RouterAlias.Value)
	}
	if s.Perf.PublicIP.Status.IsAvailable() && s.Perf.PublicIP.Value != "" {
		s.Perf.PublicIP.Value = p.PublicIP(s.Perf.PublicIP.Value)
	}

	s.Perf.GatewayRTT.Reason = p.RedactText(s.Perf.GatewayRTT.Reason)
	s.Perf.ExternalRTT.Reason = p.RedactText(s.Perf.ExternalRTT.Reason)
	s.Perf.DNSRTT.Reason = p.RedactText(s.Perf.DNSRTT.Reason)
	s.Perf.PublicIP.Reason = p.RedactText(s.Perf.PublicIP.Reason)
	s.Perf.IperfThroughputMbps.Reason = p.RedactText(s.Perf.IperfThroughputMbps.Reason)
}
