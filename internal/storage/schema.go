package storage

import (
	"database/sql"
	"fmt"
)

const currentSchemaVersion = 2

var migrations = []struct {
	version int
	sql     string
}{
	{
		version: 1,
		sql: `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	mode TEXT NOT NULL,
	status TEXT NOT NULL,
	is_demo INTEGER NOT NULL DEFAULT 0,
	raw_identifiers INTEGER NOT NULL DEFAULT 0,
	interface_name TEXT NOT NULL DEFAULT '',
	os TEXT NOT NULL,
	arch TEXT NOT NULL,
	app_version TEXT NOT NULL,
	started_at TEXT NOT NULL,
	ended_at TEXT,
	duration_ms INTEGER NOT NULL DEFAULT 0,
	sample_count INTEGER NOT NULL DEFAULT 0,
	missed_ticks INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_started_at ON sessions(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_name ON sessions(name);

CREATE TABLE IF NOT EXISTS session_configs (
	session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
	config_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS capabilities (
	session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
	report_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS location_markers (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	label TEXT NOT NULL,
	visit_index INTEGER NOT NULL DEFAULT 1,
	started_at TEXT NOT NULL,
	ended_at TEXT,
	elapsed_start_ms INTEGER NOT NULL DEFAULT 0,
	elapsed_end_ms INTEGER,
	removed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_markers_session ON location_markers(session_id, id);

CREATE TABLE IF NOT EXISTS samples (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	seq INTEGER NOT NULL,
	timestamp TEXT NOT NULL,
	elapsed_ms INTEGER NOT NULL,
	marker_id INTEGER REFERENCES location_markers(id) ON DELETE SET NULL,
	marker_label TEXT NOT NULL DEFAULT '',
	interface_name TEXT NOT NULL DEFAULT '',
	connectivity TEXT NOT NULL,
	rssi_dbm INTEGER,
	rssi_status TEXT NOT NULL,
	gw_rtt_ms REAL,
	gw_status TEXT NOT NULL,
	ext_rtt_ms REAL,
	ext_status TEXT NOT NULL,
	dns_rtt_ms REAL,
	dns_status TEXT NOT NULL,
	bssid TEXT NOT NULL DEFAULT '',
	ssid TEXT NOT NULL DEFAULT '',
	delayed INTEGER NOT NULL DEFAULT 0,
	missed_before INTEGER NOT NULL DEFAULT 0,
	is_demo INTEGER NOT NULL DEFAULT 0,
	raw_identifiers INTEGER NOT NULL DEFAULT 0,
	wireless_json TEXT NOT NULL,
	perf_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_samples_session_seq ON samples(session_id, seq);
CREATE INDEX IF NOT EXISTS idx_samples_marker ON samples(marker_id);

CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
	timestamp TEXT NOT NULL,
	elapsed_ms INTEGER NOT NULL,
	severity TEXT NOT NULL,
	type TEXT NOT NULL,
	message TEXT NOT NULL,
	observation TEXT NOT NULL DEFAULT '',
	explanation TEXT NOT NULL DEFAULT '',
	marker_id INTEGER,
	marker_label TEXT NOT NULL DEFAULT '',
	duration_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_session_elapsed ON events(session_id, elapsed_ms);
`,
	},
	{
		version: 2,
		sql: `
CREATE TABLE IF NOT EXISTS policy_audits (
	id TEXT PRIMARY KEY,
	timestamp TEXT NOT NULL,
	network_label TEXT NOT NULL,
	interface_name TEXT NOT NULL DEFAULT '',
	policy_fingerprint TEXT NOT NULL,
	raw_identifiers INTEGER NOT NULL DEFAULT 0,
	report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_policy_audits_ts ON policy_audits(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_policy_audits_net ON policy_audits(network_label, timestamp DESC);
`,
	},
}

func migrate(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	var cur int
	row := db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations;`)
	if err := row.Scan(&cur); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}

	for _, m := range migrations {
		if m.version <= cur {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration v%d: %w", m.version, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES (?, datetime('now'));`, m.version); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration v%d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
