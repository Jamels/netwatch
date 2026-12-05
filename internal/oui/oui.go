// Package oui provides offline, locally bundled IEEE MA-L OUI vendor lookup.
// It strictly checks locally administered and multicast bits and never guesses
// device models from MAC addresses.
package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

//go:embed oui.tsv.gz
var embeddedOUI []byte

// SourceName identifies the local IEEE OUI lookup source.
const SourceName = "oui-db"

// LookupResult captures the outcome of a MAC OUI lookup without fabrication.
type LookupResult struct {
	Vendor              string
	OUI                 string
	LocallyAdministered bool
	Multicast           bool
	Found               bool
	Source              string
}

var (
	loadOnce sync.Once
	ouiTable map[[3]byte]string
)

func ensureLoaded() {
	loadOnce.Do(func() {
		ouiTable = make(map[[3]byte]string, 42000)
		gz, err := gzip.NewReader(bytes.NewReader(embeddedOUI))
		if err != nil {
			return
		}
		defer gz.Close()

		scanner := bufio.NewScanner(gz)
		for scanner.Scan() {
			line := scanner.Text()
			tab := strings.IndexByte(line, '\t')
			if tab != 6 || tab+1 >= len(line) {
				continue
			}
			rawHex := line[:6]
			rawBytes, err := hex.DecodeString(rawHex)
			if err != nil || len(rawBytes) != 3 {
				continue
			}
			var key [3]byte
			copy(key[:], rawBytes)
			vendor := strings.TrimSpace(line[tab+1:])
			if vendor != "" {
				ouiTable[key] = vendor
			}
		}
	})
}

// Count returns the number of loaded IEEE MA-L OUI prefixes.
func Count() int {
	ensureLoaded()
	return len(ouiTable)
}

// NormalizeMAC parses common MAC formats (colon, dash, Cisco dot notation,
// unseparated hex, and BSD/macOS arp single-digit octets like "a4:2b:8c:1:2:f")
// into canonical lowercase colon-separated aa:bb:cc:dd:ee:ff and raw 6 bytes.
func NormalizeMAC(raw string) (canonical string, b [6]byte, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", b, false
	}

	var parsed []byte
	switch {
	case strings.Contains(s, ":"):
		parts := strings.Split(s, ":")
		if len(parts) != 6 {
			return "", b, false
		}
		parsed = make([]byte, 6)
		for i, p := range parts {
			if len(p) == 0 || len(p) > 2 {
				return "", b, false
			}
			v, err := strconv.ParseUint(p, 16, 8)
			if err != nil {
				return "", b, false
			}
			parsed[i] = byte(v)
		}
	case strings.Contains(s, "-"):
		parts := strings.Split(s, "-")
		if len(parts) != 6 {
			return "", b, false
		}
		parsed = make([]byte, 6)
		for i, p := range parts {
			if len(p) == 0 || len(p) > 2 {
				return "", b, false
			}
			v, err := strconv.ParseUint(p, 16, 8)
			if err != nil {
				return "", b, false
			}
			parsed[i] = byte(v)
		}
	case strings.Contains(s, "."):
		// Cisco xxxx.xxxx.xxxx
		compact := strings.ReplaceAll(s, ".", "")
		if len(compact) != 12 {
			return "", b, false
		}
		dec, err := hex.DecodeString(compact)
		if err != nil || len(dec) != 6 {
			return "", b, false
		}
		parsed = dec
	default:
		if len(s) != 12 {
			return "", b, false
		}
		dec, err := hex.DecodeString(s)
		if err != nil || len(dec) != 6 {
			return "", b, false
		}
		parsed = dec
	}

	copy(b[:], parsed)
	canonical = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
	return canonical, b, true
}

// SameOUI reports whether two MAC addresses are valid and share the same 24-bit OUI prefix.
func SameOUI(macA, macB string) bool {
	_, a, okA := NormalizeMAC(macA)
	_, b, okB := NormalizeMAC(macB)
	if !okA || !okB {
		return false
	}
	return a[0] == b[0] && a[1] == b[1] && a[2] == b[2]
}

// Lookup resolves a MAC/BSSID string against the locally bundled IEEE OUI database.
// Locally administered or multicast addresses are explicitly flagged and never matched
// against the IEEE table to avoid false vendor attribution.
func Lookup(mac string) LookupResult {
	res := LookupResult{Source: SourceName}
	_, b, ok := NormalizeMAC(mac)
	if !ok {
		return res
	}
	res.OUI = fmt.Sprintf("%02X:%02X:%02X", b[0], b[1], b[2])
	res.Multicast = b[0]&0x01 != 0
	res.LocallyAdministered = b[0]&0x02 != 0
	if res.Multicast || res.LocallyAdministered {
		return res
	}

	ensureLoaded()
	key := [3]byte{b[0], b[1], b[2]}
	if vendor, found := ouiTable[key]; found {
		res.Vendor = vendor
		res.Found = true
	}
	return res
}
