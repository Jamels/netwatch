package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestRootHelpShowsGroupedCommands(t *testing.T) {
	cmd := NewRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("root --help failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"Network Check & Monitoring:",
		"Saved Sessions & Reports:",
		"Setup & Diagnostics:",
		"audit",
		"monitor",
		"survey",
		"policies",
		"sessions",
		"doctor",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in root --help output:\n%s", want, out)
		}
	}
}
