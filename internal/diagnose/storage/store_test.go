package storage

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
)

func TestPartialLifecyclePermissionsAndRedaction(t *testing.T) {
	p := t.TempDir()
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	record := diagnostics.Demo(4)
	record.Demo = false
	record.Targets = []string{"private.network"}
	record.Label = "private label"
	record.Probes[0].Detail = "192.168.1.2"
	record.Network = &diagnostics.NetworkContext{Name: "Private Wi-Fi", Interface: "Private interface", Gateway: "192.168.1.1"}
	if err = s.Save(record, false); err != nil {
		t.Fatal(err)
	}
	if err = s.NameNetwork(record.ID, "Lab A"); err != nil {
		t.Fatal(err)
	}
	rows, err := s.List()
	if err != nil || len(rows) != 1 || !rows[0].Partial || rows[0].Label != record.Mode {
		t.Fatalf("%+v, %v", rows, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(p, "sessions.sqlite3")
	meta, err := os.Stat(db)
	if err != nil || meta.Mode().Perm() != 0600 {
		t.Fatalf("database permissions: %v %v", meta, err)
	}
	b, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private.network", "private label", "192.168.1.2", "Private Wi-Fi", "Private interface", "192.168.1.1"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("leaked %q", secret)
		}
	}
	s, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.Get(record.ID)
	if err != nil || !got.Partial || got.Targets[0] != "Endpoint 01" || got.FriendlyNetwork != "Lab A" || got.Network != nil {
		t.Fatalf("%+v %v", got, err)
	}
	if err = s.Rename(record.ID, "Baseline"); err != nil {
		t.Fatal(err)
	}
	got, err = s.Get(record.ID)
	if err != nil || got.Label != "Baseline" {
		t.Fatalf("%+v %v", got, err)
	}
	if err = s.Delete(record.ID); err != nil {
		t.Fatal(err)
	}
	rows, err = s.List()
	if err != nil || len(rows) != 0 {
		t.Fatalf("%+v %v", rows, err)
	}
}

func TestCheckpointPreservesStoredNetworkName(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	record := diagnostics.Session{ID: ID(), Mode: diagnostics.SurveyMode, Partial: true}
	if err := s.Save(record, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Lab A", ""} {
		if err := s.NameNetwork(record.ID, name); err != nil {
			t.Fatal(err)
		}
		if name == "" {
			record.FriendlyNetwork = "Lab A"
			record.Partial = false
		}
		if err := s.Save(record, false); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(record.ID)
		if err != nil || got.FriendlyNetwork != name || got.Partial != record.Partial {
			t.Fatalf("checkpoint name = %q, partial = %v, err = %v; want %q, partial = %v", got.FriendlyNetwork, got.Partial, err, name, record.Partial)
		}
	}
}

func TestWriteNewDoesNotOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.md")
	for i := 0; i < 2; i++ {
		err := WriteNew(path, func(w io.Writer) error { _, err := io.WriteString(w, "report"); return err })
		if i == 0 && err != nil || i == 1 && !os.IsExist(err) {
			t.Fatalf("write %d: %v", i, err)
		}
	}
}
