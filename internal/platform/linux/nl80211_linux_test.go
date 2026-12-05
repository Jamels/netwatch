//go:build linux

package linux

import (
	"testing"

	"github.com/mdlayher/wifi"
)

func TestClassifyNL80211RSN(t *testing.T) {
	if _, ok := classifyNL80211RSN(wifi.RSNInfo{}); ok {
		t.Fatal("expected uninitialized RSNInfo to return false (never fabricate Open)")
	}

	cases := []struct {
		name string
		rsn  wifi.RSNInfo
		want string
	}{
		{
			name: "WPA2 Personal",
			rsn: wifi.RSNInfo{
				Version:         1,
				GroupCipher:     wifi.RSNCipherCCMP128,
				PairwiseCiphers: []wifi.RSNCipher{wifi.RSNCipherCCMP128},
				AKMs:            []wifi.RSNAKM{wifi.RSNAkmPSK},
			},
			want: "WPA2 Personal",
		},
		{
			name: "WPA3 Personal",
			rsn: wifi.RSNInfo{
				Version:         1,
				GroupCipher:     wifi.RSNCipherCCMP128,
				PairwiseCiphers: []wifi.RSNCipher{wifi.RSNCipherCCMP128},
				AKMs:            []wifi.RSNAKM{wifi.RSNAkmSAE},
			},
			want: "WPA3 Personal",
		},
		{
			name: "WPA2/WPA3 Transition",
			rsn: wifi.RSNInfo{
				Version:         1,
				GroupCipher:     wifi.RSNCipherCCMP128,
				PairwiseCiphers: []wifi.RSNCipher{wifi.RSNCipherCCMP128},
				AKMs:            []wifi.RSNAKM{wifi.RSNAkmPSK, wifi.RSNAkmSAE},
			},
			want: "WPA2/WPA3 Transition",
		},
		{
			name: "WPA2 Enterprise",
			rsn: wifi.RSNInfo{
				Version:         1,
				GroupCipher:     wifi.RSNCipherCCMP128,
				PairwiseCiphers: []wifi.RSNCipher{wifi.RSNCipherCCMP128},
				AKMs:            []wifi.RSNAKM{wifi.RSNAkm8021X},
			},
			want: "WPA2 Enterprise",
		},
		{
			name: "WPA3 Enterprise SuiteB",
			rsn: wifi.RSNInfo{
				Version:         1,
				GroupCipher:     wifi.RSNCipherGCMP256,
				PairwiseCiphers: []wifi.RSNCipher{wifi.RSNCipherGCMP256},
				AKMs:            []wifi.RSNAKM{wifi.RSNAkm8021XSuiteB},
			},
			want: "WPA3 Enterprise",
		},
		{
			name: "OWE",
			rsn: wifi.RSNInfo{
				Version:         1,
				GroupCipher:     wifi.RSNCipherCCMP128,
				PairwiseCiphers: []wifi.RSNCipher{wifi.RSNCipherCCMP128},
				AKMs:            []wifi.RSNAKM{wifi.RSNAKM(0x000FAC12)},
			},
			want: "OWE (Enhanced Open)",
		},
	}

	for _, tc := range cases {
		got, ok := classifyNL80211RSN(tc.rsn)
		if !ok || got != tc.want {
			t.Fatalf("%s: got (%q, %v), want (%q, true)", tc.name, got, ok, tc.want)
		}
	}
}
