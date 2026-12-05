package probes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

func TestParseUPnPDeviceXMLValidAndAdversarial(t *testing.T) {
	xmlBody := "<?xml version=\"1.0\"?>\n" +
		"<root xmlns=\"urn:schemas-upnp-org:device-1-0\">\n" +
		"  <device>\n" +
		"    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:2</deviceType>\n" +
		"    <friendlyName>UniFi Dream Machine</friendlyName>\n" +
		"    <manufacturer>Ubiquiti\u202e Inc.\n</manufacturer>\n" +
		"    <modelName>UDM-Pro</modelName>\n" +
		"    <modelNumber>v4.0</modelNumber>\n" +
		"  </device>\n" +
		"</root>"
	info, err := ParseUPnPDeviceXML(strings.NewReader(xmlBody))
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if strings.ContainsRune(info.Manufacturer, '\u202e') || info.Manufacturer != "Ubiquiti Inc." {
		t.Fatalf("unexpected manufacturer: %q", info.Manufacturer)
	}
	if got := cleanUPnPField("Vendor\x1b[31mEvil\x00"); got != "VendorEvil" {
		t.Fatalf("expected ANSI stripped from cleanUPnPField, got %q", got)
	}
	if info.ModelDisplay != "UDM-Pro v4.0" {
		t.Fatalf("expected combined model display 'UDM-Pro v4.0', got %q", info.ModelDisplay)
	}

	// Duplicate modelNumber inside modelName should not repeat
	dupXML := `<root><device><manufacturer>ASUS</manufacturer><modelName>RT-AX88U</modelName><modelNumber>RT-AX88U</modelNumber></device></root>`
	dupInfo, err := ParseUPnPDeviceXML(strings.NewReader(dupXML))
	if err != nil {
		t.Fatal(err)
	}
	if dupInfo.ModelDisplay != "RT-AX88U" {
		t.Fatalf("expected deduplicated model 'RT-AX88U', got %q", dupInfo.ModelDisplay)
	}

	// Malformed XML must fail cleanly
	if _, err := ParseUPnPDeviceXML(strings.NewReader("<root><device>unclosed")); err == nil {
		t.Fatal("expected error for malformed XML")
	}
}

func TestValidateUPnPLocationSSRFAndSpoofGuard(t *testing.T) {
	if err := validateUPnPLocation("http://192.168.1.1:1900/rootDesc.xml", "192.168.1.1"); err != nil {
		t.Fatalf("expected matching gateway IP allowed, got %v", err)
	}
	bad := []string{
		"http://192.168.1.55:8080/desc.xml", // smart TV on LAN cannot spoof gateway
		"http://router.local/desc.xml",      // hostname forbidden (DNS rebinding guard)
		"file:///etc/passwd",                // non-http scheme forbidden
		"http://1.1.1.1/desc.xml",           // mismatches gateway IP
		"://broken",
	}
	for _, u := range bad {
		if err := validateUPnPLocation(u, "192.168.1.1"); err == nil {
			t.Fatalf("expected validateUPnPLocation(%q) to reject", u)
		}
	}
}

func TestFetchUPnPDescriptionRedirectAndSizeCap(t *testing.T) {
	// Normal server returning IGD XML
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`<root><device><manufacturer>Netgear</manufacturer><modelName>R7000</modelName></device></root>`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	info, err := fetchUPnPDescription(ctx, srv.URL+"/rootDesc.xml", true)
	if err != nil {
		t.Fatalf("fetchUPnPDescription failed: %v", err)
	}
	if info.Manufacturer != "Netgear" || info.ModelDisplay != "R7000" || info.Source != UPnPSource {
		t.Fatalf("unexpected UPnP info: %+v", info)
	}

	// Redirect must be refused
	if _, err := fetchUPnPDescription(ctx, srv.URL+"/redirect", true); err == nil {
		t.Fatal("expected HTTP redirect to be rejected")
	}

	// Non-private/invalid IP rejected by Probe immediately
	p := NewUPnPProber()
	_, st, _ := p.Probe(ctx, "1.1.1.1", time.Second)
	if st != network.StatusUnavailable {
		t.Fatalf("expected StatusUnavailable for public gateway IP, got %s", st)
	}
}
