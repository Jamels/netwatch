//go:build ignore

// Command gen_oui generates internal/oui/oui.tsv.gz from the IEEE MA-L OUI CSV.
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var sources = []string{
	"https://standards-oui.ieee.org/oui/oui.csv",
	"https://raw.githubusercontent.com/endobit/oui/v0.7.0/oui.csv",
}

func main() {
	rawCSV, srcURL, err := fetchCSV()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to download OUI CSV: %v\n", err)
		os.Exit(1)
	}

	r := csv.NewReader(bytes.NewReader(rawCSV))
	r.ReuseRecord = true
	r.FieldsPerRecord = -1

	entries := make(map[string]string, 42000)
	first := true
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "csv read error: %v\n", err)
			os.Exit(1)
		}
		if first {
			first = false
			if len(rec) >= 3 && strings.EqualFold(strings.TrimSpace(rec[0]), "Registry") {
				continue
			}
		}
		if len(rec) < 3 {
			continue
		}
		assign := strings.ToUpper(strings.TrimSpace(rec[1]))
		if len(assign) != 6 || !isHex(assign) {
			continue
		}
		org := sanitizeOrg(rec[2])
		if org == "" {
			continue
		}
		if _, exists := entries[assign]; !exists {
			entries[assign] = org
		}
	}

	if len(entries) < 30000 {
		fmt.Fprintf(os.Stderr, "unexpectedly small OUI dataset: %d entries\n", len(entries))
		os.Exit(1)
	}

	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gzip writer: %v\n", err)
		os.Exit(1)
	}
	for _, k := range keys {
		line := k + "\t" + entries[k] + "\n"
		if _, err := gz.Write([]byte(line)); err != nil {
			fmt.Fprintf(os.Stderr, "gzip write: %v\n", err)
			os.Exit(1)
		}
	}
	if err := gz.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "gzip close: %v\n", err)
		os.Exit(1)
	}

	outPath := filepath.Join("internal", "oui", "oui.tsv.gz")
	if _, err := os.Stat("gen_oui.go"); err == nil {
		outPath = "oui.tsv.gz"
	}
	if err := os.WriteFile(outPath, buf.Bytes(), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", outPath, err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s (%d entries, %d bytes) from %s\n", outPath, len(entries), buf.Len(), srcURL)
}

func fetchCSV() ([]byte, string, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	var lastErr error
	for _, u := range sources {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "netwatch-oui-generator/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || readErr != nil {
			if readErr != nil {
				lastErr = readErr
			} else {
				lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, u)
			}
			continue
		}
		if len(data) > 0 {
			return data, u, nil
		}
	}
	return nil, "", lastErr
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sanitizeOrg(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		if r == ' ' || r == '\t' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		lastSpace = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
