package linux

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestLiveLinuxProviderOnVM(t *testing.T) {
	if os.Getenv("NETWATCH_LIVE_SMOKE") != "1" {
		t.Skip("set NETWATCH_LIVE_SMOKE=1 on an authorised Linux host")
	}
	p := NewProvider()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ifaces, err := p.ListInterfaces(ctx)
	if err != nil {
		t.Fatalf("ListInterfaces failed: %v", err)
	}
	if len(ifaces) == 0 {
		t.Fatal("expected at least loopback interface")
	}

	route, err := p.DefaultRoute(ctx)
	if err != nil {
		t.Fatalf("DefaultRoute failed: %v", err)
	}
	if !route.Available || route.Interface == "" {
		t.Fatalf("expected active default route in Linux VM, got %+v", route)
	}

	wm, err := p.WirelessInfo(ctx, route.Interface)
	if err != nil {
		t.Fatalf("WirelessInfo failed: %v", err)
	}
	// On wired/virtual Linux VM, RSSI must NOT be fabricated.
	if wm.Associated && !wm.RSSI.Status.IsAvailable() {
		t.Fatalf("associated wireless must report valid RSSI: %+v", wm)
	}
	if !wm.Associated && wm.RSSI.Status.IsAvailable() {
		t.Fatalf("unassociated or wired interface must not fabricate RSSI: %+v", wm)
	}

	caps := p.Capabilities(ctx, route.Interface)
	if caps.OS != "linux" || len(caps.Items) == 0 {
		t.Fatalf("unexpected Capabilities report: %+v", caps)
	}
}
