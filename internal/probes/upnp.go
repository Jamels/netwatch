package probes

import (
	"bufio"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
)

// UPnPSource identifies metadata discovered via read-only UPnP IGD SSDP/HTTP XML.
const UPnPSource = "upnp-igd"

// UPnPDeviceInfo holds sanitized router/gateway identity fields parsed from a UPnP root device XML document.
type UPnPDeviceInfo struct {
	Manufacturer string
	ModelName    string
	ModelNumber  string
	ModelDisplay string
	FriendlyName string
	DeviceType   string
	Location     string
	Source       string
}

type upnpCacheEntry struct {
	gatewayIP string
	info      UPnPDeviceInfo
	status    network.MetricStatus
	reason    string
	fetchedAt time.Time
}

// UPnPProber performs bounded, read-only, opt-in SSDP M-SEARCH and XML description fetches
// restricted strictly to the active local gateway IP.
type UPnPProber struct {
	mu    sync.Mutex
	cache *upnpCacheEntry
}

func NewUPnPProber() *UPnPProber {
	return &UPnPProber{}
}

// Probe discovers read-only UPnP IGD metadata for gatewayIP.
// Results are cached per gatewayIP (5m for positive hits, 60s for unavailable) so repeated ticks stay lightweight.
func (p *UPnPProber) Probe(ctx context.Context, gatewayIP string, timeout time.Duration) (UPnPDeviceInfo, network.MetricStatus, string) {
	gw := strings.TrimSpace(gatewayIP)
	ip := net.ParseIP(gw)
	if ip == nil {
		return UPnPDeviceInfo{}, network.StatusUnavailable, "no valid gateway IP for UPnP discovery"
	}
	if !ip.IsPrivate() && !ip.IsLinkLocalUnicast() {
		return UPnPDeviceInfo{}, network.StatusUnavailable, "gateway IP is not a private/link-local LAN address"
	}

	now := time.Now()
	p.mu.Lock()
	if p.cache != nil && p.cache.gatewayIP == ip.String() {
		ttl := 60 * time.Second
		if p.cache.status == network.StatusOK {
			ttl = 5 * time.Minute
		}
		if now.Sub(p.cache.fetchedAt) < ttl {
			c := *p.cache
			p.mu.Unlock()
			return c.info, c.status, c.reason
		}
	}
	p.mu.Unlock()

	if timeout <= 0 || timeout > 1200*time.Millisecond {
		timeout = 1200 * time.Millisecond
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	locs, err := discoverSSDP(cctx, ip.String())
	if err != nil && len(locs) == 0 {
		res := UPnPDeviceInfo{}
		status := network.StatusUnavailable
		reason := "UPnP SSDP discovery failed: " + privacy.SanitizeTerminal(err.Error())
		if errors.Is(err, context.DeadlineExceeded) {
			reason = "router did not respond to read-only UPnP IGD discovery"
		}
		p.storeCache(ip.String(), res, status, reason, now)
		return res, status, reason
	}

	for _, loc := range locs {
		if err := validateUPnPLocation(loc, ip.String()); err != nil {
			continue
		}
		info, err := fetchUPnPDescription(cctx, loc, false)
		if err != nil {
			continue
		}
		info.Source = UPnPSource
		info.Location = loc
		if info.Manufacturer != "" || info.ModelDisplay != "" {
			p.storeCache(ip.String(), info, network.StatusOK, "", now)
			return info, network.StatusOK, ""
		}
	}

	reason := "router did not expose UPnP IGD device metadata"
	p.storeCache(ip.String(), UPnPDeviceInfo{}, network.StatusUnavailable, reason, now)
	return UPnPDeviceInfo{}, network.StatusUnavailable, reason
}

func (p *UPnPProber) storeCache(gwIP string, info UPnPDeviceInfo, st network.MetricStatus, reason string, at time.Time) {
	p.mu.Lock()
	p.cache = &upnpCacheEntry{
		gatewayIP: gwIP,
		info:      info,
		status:    st,
		reason:    reason,
		fetchedAt: at,
	}
	p.mu.Unlock()
}

func discoverSSDP(ctx context.Context, gatewayIP string) ([]string, error) {
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetReadDeadline(time.Now())
		case <-done:
		}
	}()
	defer close(done)

	deadline := time.Now().Add(900 * time.Millisecond)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	targets := []string{
		"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"upnp:rootdevice",
	}
	dests := []*net.UDPAddr{
		{IP: net.IPv4(239, 255, 255, 250), Port: 1900},
	}
	if gw := net.ParseIP(gatewayIP); gw != nil && gw.To4() != nil {
		dests = append(dests, &net.UDPAddr{IP: gw.To4(), Port: 1900})
	}

	for _, d := range dests {
		for _, st := range targets {
			msg := fmt.Sprintf(
				"M-SEARCH * HTTP/1.1\r\nHOST: %s:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: %s\r\n\r\n",
				d.IP.String(), st,
			)
			_, _ = conn.WriteTo([]byte(msg), d)
		}
	}

	seen := map[string]bool{}
	var locations []string
	buf := make([]byte, 4096)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			break
		}
		if loc := parseSSDPLocation(string(buf[:n])); loc != "" && !seen[loc] {
			seen[loc] = true
			locations = append(locations, loc)
		}
	}
	return locations, nil
}

func parseSSDPLocation(resp string) string {
	scanner := bufio.NewScanner(strings.NewReader(resp))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		if strings.EqualFold(key, "LOCATION") {
			return strings.TrimSpace(line[colon+1:])
		}
	}
	return ""
}

// validateUPnPLocation enforces strict SSRF and LAN spoof prevention:
// only http/https URLs whose literal IP host matches expectedGatewayIP are permitted.
func validateUPnPLocation(rawURL, expectedGatewayIP string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported UPnP URL scheme %q", u.Scheme)
	}
	host := u.Hostname()
	hostIP := net.ParseIP(host)
	if hostIP == nil {
		return fmt.Errorf("UPnP URL host %q must be a literal IP matching gateway", host)
	}
	gwIP := net.ParseIP(strings.TrimSpace(expectedGatewayIP))
	if gwIP == nil || !hostIP.Equal(gwIP) {
		return fmt.Errorf("UPnP location host %s does not match active gateway %s", hostIP.String(), expectedGatewayIP)
	}
	return nil
}

func fetchUPnPDescription(ctx context.Context, rawURL string, allowLoopbackForTest bool) (UPnPDeviceInfo, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return UPnPDeviceInfo{}, err
	}
	if !allowLoopbackForTest {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || (!ip.IsPrivate() && !ip.IsLinkLocalUnicast()) {
			return UPnPDeviceInfo{}, errors.New("disallowed UPnP target IP")
		}
	}
	client := &http.Client{
		Timeout: 1500 * time.Millisecond,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return UPnPDeviceInfo{}, err
	}
	req.Header.Set("User-Agent", "NetWatch/1.0 UPnP-ReadOnly")
	resp, err := client.Do(req)
	if err != nil {
		return UPnPDeviceInfo{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return UPnPDeviceInfo{}, fmt.Errorf("HTTP %d from UPnP description endpoint", resp.StatusCode)
	}
	// Cap body read strictly at 64 KiB
	limited := io.LimitReader(resp.Body, 64*1024)
	info, err := ParseUPnPDeviceXML(limited)
	if err != nil {
		return UPnPDeviceInfo{}, err
	}
	info.Location = u.String()
	info.Source = UPnPSource
	return info, nil
}

type upnpRootXML struct {
	Device struct {
		DeviceType   string `xml:"deviceType"`
		FriendlyName string `xml:"friendlyName"`
		Manufacturer string `xml:"manufacturer"`
		ModelName    string `xml:"modelName"`
		ModelNumber  string `xml:"modelNumber"`
	} `xml:"device"`
}

// ParseUPnPDeviceXML parses a UPnP root device XML document cleanly and sanitizes every field.
func ParseUPnPDeviceXML(r io.Reader) (UPnPDeviceInfo, error) {
	var root upnpRootXML
	dec := xml.NewDecoder(r)
	if err := dec.Decode(&root); err != nil {
		return UPnPDeviceInfo{}, err
	}
	mfg := cleanUPnPField(root.Device.Manufacturer)
	modelName := cleanUPnPField(root.Device.ModelName)
	modelNum := cleanUPnPField(root.Device.ModelNumber)
	friendly := cleanUPnPField(root.Device.FriendlyName)
	devType := cleanUPnPField(root.Device.DeviceType)

	modelDisplay := modelName
	if modelDisplay == "" {
		modelDisplay = modelNum
	} else if modelNum != "" && !strings.Contains(strings.ToLower(modelDisplay), strings.ToLower(modelNum)) {
		modelDisplay = modelDisplay + " " + modelNum
	}

	return UPnPDeviceInfo{
		Manufacturer: mfg,
		ModelName:    modelName,
		ModelNumber:  modelNum,
		ModelDisplay: trimRunes(modelDisplay, 80),
		FriendlyName: friendly,
		DeviceType:   devType,
		Source:       UPnPSource,
	}, nil
}

func cleanUPnPField(s string) string {
	cleaned := privacy.SanitizeTerminal(strings.TrimSpace(s))
	return trimRunes(cleaned, 80)
}

func trimRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	var b strings.Builder
	i := 0
	for _, r := range s {
		if i >= max {
			break
		}
		b.WriteRune(r)
		i++
	}
	return strings.TrimSpace(b.String())
}
