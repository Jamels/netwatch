package reports

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
)

func TestComparePartialProfile(t *testing.T) {
	a, b := diagnostics.Demo(0), diagnostics.Demo(0)
	a.Mode, b.Mode = "Test application", "Test application"
	a.Targets = append(a.Targets, "https://other.example:443")
	b.Targets = append([]string(nil), a.Targets...)
	a.Protocols, b.Protocols = []string{"https", "https"}, []string{"https", "https"}
	a.Routes = append(a.Routes, a.Routes[0])
	p := a.Probes[3]
	p.Endpoint = 2
	a.Probes = append(a.Probes, p)
	b.Partial = true
	diff := Compare(a, b)
	if diff.Count != 4 || len(diff.Changed) != 0 || len(diff.Incomparable) != 1 ||
		!strings.Contains(diff.Incomparable[0], "02 / HTTP") {
		t.Fatalf("completed first endpoint was not compared: %+v", diff)
	}
	var out bytes.Buffer
	if err := WriteComparison(&out, diff, "markdown"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "partial") {
		t.Fatalf("partial recording not marked: %s", out.String())
	}
}
