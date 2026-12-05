package oui

import "testing"

func TestOUIEmbeddedCountAndKnownVendors(t *testing.T) {
	if n := Count(); n < 30000 {
		t.Fatalf("expected >30000 OUI entries, got %d", n)
	}

	cases := []struct {
		mac    string
		vendor string
	}{
		{"00:15:6d:aa:bb:cc", "Ubiquiti Inc"},
		{"00-03-93-11-22-33", "Apple, Inc."},
		{"0012.F044.5566", "Intel Corporate"},
		{"000AEB010203", "TP-LINK TECHNOLOGIES CO.,LTD."},
		{"00:00:0c:01:02:03", "Cisco Systems, Inc"},
	}

	for _, tc := range cases {
		res := Lookup(tc.mac)
		if !res.Found || res.Vendor != tc.vendor {
			t.Fatalf("Lookup(%q): got found=%v vendor=%q, want found=true vendor=%q",
				tc.mac, res.Found, res.Vendor, tc.vendor)
		}
		if res.Source != SourceName {
			t.Fatalf("expected source %q, got %q", SourceName, res.Source)
		}
		if res.LocallyAdministered || res.Multicast {
			t.Fatalf("Lookup(%q): unexpected LAA/multicast flags: %+v", tc.mac, res)
		}
	}
}

func TestNormalizeMACFormatsAndSingleDigitOctets(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"a4:2b:8c:1:2:f", "a4:2b:8c:01:02:0f", true},
		{"A4-2B-8C-01-02-0F", "a4:2b:8c:01:02:0f", true},
		{"a42b.8c01.020f", "a4:2b:8c:01:02:0f", true},
		{"A42B8C01020F", "a4:2b:8c:01:02:0f", true},
		{"", "", false},
		{"not-a-mac", "", false},
		{"aa:bb:cc:dd:ee", "", false},
		{"aa:bb:cc:dd:ee:zz", "", false},
	}

	for _, tc := range cases {
		got, _, ok := NormalizeMAC(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("NormalizeMAC(%q): got (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestLocallyAdministeredAndMulticastNeverFabricate(t *testing.T) {
	laaMACs := []string{
		"5a:c3:3c:28:67:08", // VM gateway LAA MAC (0x5a & 0x02 != 0)
		"02:de:mo:ap:01:01", // invalid hex + check below
		"02:15:6d:11:22:33", // Ubiquiti bits with LAA bit set -> must NOT match Ubiquiti
		"01:15:6d:11:22:33", // Multicast bit set -> must NOT match
		"invalid",
		"",
	}
	for _, mac := range laaMACs {
		res := Lookup(mac)
		if res.Found || res.Vendor != "" {
			t.Fatalf("Lookup(%q) must not fabricate or match vendor: %+v", mac, res)
		}
	}

	vmRes := Lookup("5a:c3:3c:28:67:08")
	if !vmRes.LocallyAdministered || vmRes.Found {
		t.Fatalf("expected LocallyAdministered=true, Found=false for 5a:c3:3c:28:67:08, got %+v", vmRes)
	}
}

func TestSameOUI(t *testing.T) {
	if !SameOUI("00:15:6d:11:22:33", "00:15:6d:44:55:66") {
		t.Fatal("expected SameOUI true for matching OUI")
	}
	if SameOUI("00:15:6d:11:22:33", "00:03:93:11:22:33") {
		t.Fatal("expected SameOUI false for differing OUI")
	}
	if SameOUI("bad", "00:03:93:11:22:33") {
		t.Fatal("expected SameOUI false for invalid MAC")
	}
}
