package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Jamels/netwatch/internal/network"
)

func TestStoreLifecycleMarkersCrashRecoveryAndPermissions(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sub", "netwatch.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on sqlite file, got %o", info.Mode().Perm())
	}

	t0 := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	sess := network.Session{
		ID:            NewSessionID(t0),
		Name:          "office-walk",
		Mode:          network.ModeSurvey,
		Status:        network.SessionRecording,
		InterfaceName: "wlan0",
		OS:            "linux",
		Arch:          "amd64",
		AppVersion:    "test",
		StartedAt:     t0,
	}
	cfg := network.SessionConfig{IntervalMs: 1000, ExternalTarget: "1.1.1.1"}
	caps := network.CapabilityReport{OS: "linux", Arch: "amd64", WirelessBackend: "nl80211"}

	if err := st.CreateSession(sess, cfg, caps); err != nil {
		t.Fatal(err)
	}

	m1, v1, err := st.StartLocationMarker(sess.ID, "Office", t0, 0)
	if err != nil || v1 != 1 {
		t.Fatalf("expected visit 1, got id=%d visit=%d err=%v", m1, v1, err)
	}
	if err := st.InsertSample(sess.ID, network.Sample{
		Seq:           0,
		Timestamp:     t0,
		ElapsedMs:     0,
		MarkerID:      m1,
		MarkerLabel:   "Office",
		InterfaceName: "wlan0",
		Connectivity:  network.ConnOnline,
		Wireless:      network.WirelessMetrics{RSSI: network.OKInt(-44, "dBm", "test", t0)},
		Perf:          network.PerfMetrics{GatewayRTT: network.OKFloat(2.1, "ms", "test", t0)},
	}); err != nil {
		t.Fatal(err)
	}

	m2, v2, err := st.StartLocationMarker(sess.ID, "Kitchen", t0.Add(2*time.Second), 2000)
	if err != nil || v2 != 1 {
		t.Fatalf("expected visit 1 for Kitchen, got id=%d visit=%d err=%v", m2, v2, err)
	}
	if err := st.InsertSample(sess.ID, network.Sample{
		Seq:           1,
		Timestamp:     t0.Add(2 * time.Second),
		ElapsedMs:     2000,
		MarkerID:      m2,
		MarkerLabel:   "Kitchen",
		InterfaceName: "wlan0",
		Connectivity:  network.ConnOnline,
		Wireless:      network.WirelessMetrics{RSSI: network.OKInt(-62, "dBm", "test", t0)},
		Perf:          network.PerfMetrics{GatewayRTT: network.OKFloat(4.5, "ms", "test", t0)},
	}); err != nil {
		t.Fatal(err)
	}

	// Repeated visit to Office -> visit_index must be 2
	m3, v3, err := st.StartLocationMarker(sess.ID, "Office", t0.Add(5*time.Second), 5000)
	if err != nil || v3 != 2 {
		t.Fatalf("expected visit 2 for Office, got id=%d visit=%d err=%v", m3, v3, err)
	}
	if err := st.InsertEvent(network.Event{
		SessionID:   sess.ID,
		Timestamp:   t0.Add(5 * time.Second),
		ElapsedMs:   5000,
		Severity:    network.SeverityInfo,
		Type:        "location_marked",
		Message:     "Location marked: Office (visit #2)",
		MarkerID:    m3,
		MarkerLabel: "Office",
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate unexpected crash by closing WITHOUT calling FinishSession, then reopening.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer reopened.Close()

	bundle, err := reopened.GetSessionData("latest")
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Session.Status != network.SessionInterrupted {
		t.Fatalf("expected crashed session recovered as interrupted, got %q", bundle.Session.Status)
	}
	if len(bundle.Samples) != 2 || len(bundle.Markers) != 3 || len(bundle.Events) != 1 {
		t.Fatalf("unexpected recovered counts: samples=%d markers=%d events=%d",
			len(bundle.Samples), len(bundle.Markers), len(bundle.Events))
	}

	// Rename marker m2 without altering measurements
	if err := reopened.RenameLocationMarker(sess.ID, m2, "Pantry"); err != nil {
		t.Fatal(err)
	}
	bundle, err = reopened.GetSessionData(sess.ID[:12])
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Samples[1].MarkerLabel != "Pantry" || bundle.Samples[1].Wireless.RSSI.Value != -62 {
		t.Fatalf("marker rename altered measurements or failed: %+v", bundle.Samples[1])
	}

	// Remove marker m2 without deleting or corrupting underlying sample
	if err := reopened.RemoveLocationMarker(sess.ID, m2); err != nil {
		t.Fatal(err)
	}
	bundle, err = reopened.GetSessionData("office-walk")
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Samples) != 2 || bundle.Samples[1].MarkerLabel != "" || bundle.Samples[1].Wireless.RSSI.Value != -62 {
		t.Fatalf("marker removal corrupted samples: %+v", bundle.Samples[1])
	}
}

func TestStoreRetentionAndDelete(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "ret.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	oldTime := time.Now().Add(-100 * 24 * time.Hour)
	newTime := time.Now().Add(-1 * time.Hour)

	if err := st.CreateSession(network.Session{
		ID: "old-1", Name: "old", Mode: network.ModeMonitor, Status: network.SessionCompleted,
		OS: "linux", Arch: "amd64", AppVersion: "1", StartedAt: oldTime,
	}, network.SessionConfig{}, network.CapabilityReport{}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(network.Session{
		ID: "new-1", Name: "new", Mode: network.ModeMonitor, Status: network.SessionCompleted,
		OS: "linux", Arch: "amd64", AppVersion: "1", StartedAt: newTime,
	}, network.SessionConfig{}, network.CapabilityReport{}); err != nil {
		t.Fatal(err)
	}

	pruned, err := st.PruneOlderThan(time.Now().Add(-30 * 24 * time.Hour))
	if err != nil || pruned != 1 {
		t.Fatalf("expected 1 pruned session, got %d err=%v", pruned, err)
	}
	list, err := st.ListSessions(10)
	if err != nil || len(list) != 1 || list[0].ID != "new-1" {
		t.Fatalf("unexpected remaining sessions: %+v", list)
	}

	if _, err := st.DeleteSession("latest"); err != nil {
		t.Fatal(err)
	}
	list, _ = st.ListSessions(10)
	if len(list) != 0 {
		t.Fatalf("expected 0 sessions after delete, got %d", len(list))
	}
}

func TestOpeningSecondHandlePreservesActiveRecording(t *testing.T) {
	path := filepath.Join(t.TempDir(), "active.db")
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	now := time.Now().UTC()
	sess := network.Session{ID: "active-one", Mode: network.ModeSurvey, Status: network.SessionRecording, StartedAt: now}
	if err := writer.CreateSession(sess, network.SessionConfig{}, network.CapabilityReport{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := writer.StartLocationMarker(sess.ID, "fixture", now, 0); err != nil {
		t.Fatal(err)
	}
	reader, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	data, err := reader.GetSessionData(sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if data.Session.Status != network.SessionRecording || data.Markers[0].EndedAt != nil {
		t.Fatalf("reader prematurely recovered active session: %+v", data.Session)
	}
	if err := writer.FinishSession(sess.ID, network.SessionCompleted, now.Add(4*time.Second), 4000, 0); err != nil {
		t.Fatal(err)
	}
	data, err = reader.GetSessionData(sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if data.Session.Status != network.SessionCompleted || data.Markers[0].EndedAt == nil || data.Markers[0].ElapsedEndMs == nil || *data.Markers[0].ElapsedEndMs != 4000 {
		t.Fatalf("final marker invalid %+v", data.Markers[0])
	}
}
