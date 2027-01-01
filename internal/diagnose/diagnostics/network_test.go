package diagnostics

import "testing"

func TestDefaultRouteMetadata(t *testing.T) {
	for _, tc := range []struct {
		os, output, nic, gateway string
	}{
		{"linux", "default via 192.0.2.1 dev wlp1s0 proto dhcp metric 100\ndefault via 192.0.2.9 dev eth0 metric 500", "wlp1s0", "192.0.2.1"},
		{"linux", "default dev ppp0", "ppp0", ""},
		{"darwin", "route to: default\n gateway: 192.0.2.1\n interface: en0", "en0", "192.0.2.1"},
		{"darwin", "gateway: fe80::1%en0\ninterface: en0", "en0", "fe80::1%en0"},
	} {
		if n := defaultRoute(tc.os, tc.output); n.Interface != tc.nic || n.Gateway != tc.gateway {
			t.Errorf("%s: got %+v; want interface %q and gateway %q", tc.os, n, tc.nic, tc.gateway)
		}
	}
}
