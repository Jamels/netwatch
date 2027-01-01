package storage

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
	"github.com/Jamels/netwatch/internal/transparency"
)

var (
	ErrSessionNotFound = errors.New("session not found")
	ErrAmbiguousID     = errors.New("session identifier matches multiple sessions")
)

// Store persists NetWatch sessions, samples, location markers, and events in SQLite.
type Store struct {
	db      *sql.DB
	path    string
	leaseMu sync.Mutex
	leases  map[string]*os.File
}

// Open initializes the SQLite database at path, enforces 0700/0600 permissions,
// runs migrations, and recovers any previously crashed recording sessions.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("database path cannot be empty")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, privacy.OwnerDirPerm); err != nil {
		return nil, fmt.Errorf("create database directory %s: %w", dir, err)
	}
	_ = os.Chmod(dir, privacy.OwnerDirPerm)

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)

	pragmas := []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA synchronous=NORMAL;`,
		`PRAGMA foreign_keys=ON;`,
		`PRAGMA busy_timeout=5000;`,
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite %s: %w", p, err)
		}
	}

	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	_ = os.Chmod(path, privacy.OwnerFilePerm)

	canonical, err := filepath.Abs(path)
	if err == nil {
		canonical, err = filepath.EvalSymlinks(canonical)
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db, path: canonical, leases: make(map[string]*os.File)}
	if _, err := s.RecoverInterruptedSessions(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("recover interrupted sessions: %w", err)
	}
	return s, nil
}

func (s *Store) Path() string { return s.path }

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	err := s.db.Close()
	for id, file := range s.leases {
		_ = file.Close()
		delete(s.leases, id)
	}
	return err
}

// Each active recording owns an OS-level advisory lock. Unlike a PID this
// survives concurrent readers and automatically releases after process death.
func (s *Store) acquireSessionLease(id string) (*os.File, error) {
	sum := sha256.Sum256([]byte(id))
	path := s.path + ".session-" + hex.EncodeToString(sum[:]) + ".lock"
	fd, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(fd.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = fd.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, nil
		}
		return nil, err
	}
	return fd, nil
}

// NewSessionID generates a concise, chronologically sortable unique session identifier.
func NewSessionID(now time.Time) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("nw-%s-%s", now.UTC().Format("20060102-150405"), hex.EncodeToString(b[:]))
}

// CreateSession persists a new session along with its configuration and capability snapshot.
func (s *Store) CreateSession(sess network.Session, cfg network.SessionConfig, caps network.CapabilityReport) error {
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	var fd *os.File
	if sess.Status == network.SessionRecording || sess.Status == network.SessionPaused {
		var err error
		fd, err = s.acquireSessionLease(sess.ID)
		if err != nil {
			return err
		}
		if fd == nil {
			return errors.New("session already has an active recorder")
		}
		defer func() {
			if fd != nil {
				_ = fd.Close()
			}
		}()
	}
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	capsJSON, err := json.Marshal(caps)
	if err != nil {
		return err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.Exec(`
		INSERT INTO sessions (
			id, name, mode, status, is_demo, raw_identifiers, interface_name,
			os, arch, app_version, started_at, ended_at, duration_ms, sample_count, missed_ticks
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		sess.ID,
		privacy.SanitizeTerminal(sess.Name),
		string(sess.Mode),
		string(sess.Status),
		boolInt(sess.IsDemo),
		boolInt(sess.RawIdentifiers),
		privacy.SanitizeTerminal(sess.InterfaceName),
		sess.OS,
		sess.Arch,
		sess.AppVersion,
		sess.StartedAt.UTC().Format(time.RFC3339Nano),
		formatOptTime(sess.EndedAt),
		sess.DurationMs,
		sess.SampleCount,
		sess.MissedTicks,
	)
	if err != nil {
		return err
	}

	if _, err := tx.Exec(`INSERT INTO session_configs (session_id, config_json) VALUES (?, ?);`, sess.ID, string(cfgJSON)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO capabilities (session_id, report_json) VALUES (?, ?);`, sess.ID, string(capsJSON)); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	if fd != nil {
		s.leases[sess.ID] = fd
		fd = nil
	}
	return nil
}

// FinishSession finalizes an active session and closes any open location marker.
func (s *Store) FinishSession(sessionID string, status network.SessionStatus, endedAt time.Time, durationMs, missedTicks int64) error {
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	endStr := endedAt.UTC().Format(time.RFC3339Nano)
	_, err = tx.Exec(`
		UPDATE sessions
		SET status = ?, ended_at = ?, duration_ms = CASE WHEN ? > duration_ms THEN ? ELSE duration_ms END,
		    missed_ticks = ?
		WHERE id = ?;`,
		string(status), endStr, durationMs, durationMs, missedTicks, sessionID,
	)
	if err != nil {
		return err
	}

	_, err = tx.Exec(`
		UPDATE location_markers
		SET ended_at = ?, elapsed_end_ms = ?
		WHERE session_id = ? AND ended_at IS NULL;`,
		endStr, durationMs, sessionID,
	)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if fd := s.leases[sessionID]; fd != nil {
		_ = fd.Close()
		delete(s.leases, sessionID)
	}
	return nil
}

// RecoverInterruptedSessions marks any unclosed 'recording' or 'paused' sessions from prior runs as 'interrupted'.
func (s *Store) RecoverInterruptedSessions() (int, error) {
	rows, err := s.db.Query(`SELECT id, started_at FROM sessions WHERE status IN ('recording', 'paused');`)
	if err != nil {
		return 0, err
	}
	type stale struct {
		id        string
		startedAt string
	}
	var list []stale
	for rows.Next() {
		var item stale
		if err := rows.Scan(&item.id, &item.startedAt); err != nil {
			_ = rows.Close()
			return 0, err
		}
		list = append(list, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()

	recovered := 0
	for _, item := range list {
		lease, err := s.acquireSessionLease(item.id)
		if err != nil {
			return recovered, err
		}
		if lease == nil {
			continue
		}
		changed, err := func() (bool, error) {
			defer lease.Close()
			// The record might have completed between the initial query and lock acquisition.
			var status string
			if err := s.db.QueryRow("SELECT status FROM sessions WHERE id = ?", item.id).Scan(&status); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return false, nil
				}
				return false, err
			}
			if status != "recording" && status != "paused" {
				return false, nil
			}
			var lastTS sql.NullString
			var lastElapsed sql.NullInt64
			var count int64
			var missed int64
			err = s.db.QueryRow(`
			SELECT MAX(timestamp), MAX(elapsed_ms), COUNT(*), COALESCE(SUM(missed_before), 0)
			FROM samples WHERE session_id = ?;`, item.id).Scan(&lastTS, &lastElapsed, &count, &missed)
			if err != nil {
				return false, err
			}
			endedAt := item.startedAt
			if lastTS.Valid && lastTS.String != "" {
				endedAt = lastTS.String
			}
			dur := lastElapsed.Int64
			tx, err := s.db.Begin()
			if err != nil {
				return false, err
			}
			_, err = tx.Exec(`
			UPDATE sessions
			SET status = ?, ended_at = ?, duration_ms = ?, sample_count = ?, missed_ticks = ?
			WHERE id = ?;`,
				string(network.SessionInterrupted), endedAt, dur, count, missed, item.id,
			)
			if err == nil {
				_, err = tx.Exec(`
				UPDATE location_markers
				SET ended_at = ?, elapsed_end_ms = ?
				WHERE session_id = ? AND ended_at IS NULL;`,
					endedAt, dur, item.id,
				)
			}
			if err != nil {
				_ = tx.Rollback()
				return false, err
			}
			if err := tx.Commit(); err != nil {
				return false, err
			}
			return true, nil
		}()
		if err != nil {
			return recovered, err
		}
		if changed {
			recovered++
		}
	}
	return recovered, nil
}

// StartLocationMarker closes any currently open marker for the session and opens a new visit record.
func (s *Store) StartLocationMarker(sessionID, label string, at time.Time, elapsedMs int64) (int64, int, error) {
	clean := privacy.SanitizeTerminal(label)
	if clean == "" {
		return 0, 0, errors.New("location label cannot be empty")
	}

	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	atStr := at.UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec(`
		UPDATE location_markers
		SET ended_at = ?, elapsed_end_ms = ?
		WHERE session_id = ? AND ended_at IS NULL;`,
		atStr, elapsedMs, sessionID,
	); err != nil {
		return 0, 0, err
	}

	var prevVisits int
	if err := tx.QueryRow(`
		SELECT COALESCE(MAX(visit_index), 0)
		FROM location_markers
		WHERE session_id = ? AND LOWER(label) = LOWER(?) AND removed = 0;`,
		sessionID, clean,
	).Scan(&prevVisits); err != nil {
		return 0, 0, err
	}
	visitIdx := prevVisits + 1

	res, err := tx.Exec(`
		INSERT INTO location_markers (session_id, label, visit_index, started_at, elapsed_start_ms, removed)
		VALUES (?, ?, ?, ?, ?, 0);`,
		sessionID, clean, visitIdx, atStr, elapsedMs,
	)
	if err != nil {
		return 0, 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return id, visitIdx, nil
}

// RenameLocationMarker renames a location marker without modifying or corrupting underlying sample metrics.
func (s *Store) RenameLocationMarker(sessionID string, markerID int64, newLabel string) error {
	clean := privacy.SanitizeTerminal(newLabel)
	if clean == "" {
		return errors.New("new location label cannot be empty")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec(`UPDATE location_markers SET label = ? WHERE id = ? AND session_id = ? AND removed = 0;`,
		clean, markerID, sessionID)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return fmt.Errorf("marker %d not found in session %s", markerID, sessionID)
	}
	if _, err := tx.Exec(`UPDATE samples SET marker_label = ? WHERE marker_id = ? AND session_id = ?;`,
		clean, markerID, sessionID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE events SET marker_label = ? WHERE marker_id = ? AND session_id = ?;`,
		clean, markerID, sessionID); err != nil {
		return err
	}
	return tx.Commit()
}

// RemoveLocationMarker clears the marker association while keeping every underlying measurement sample intact.
func (s *Store) RemoveLocationMarker(sessionID string, markerID int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec(`UPDATE location_markers SET removed = 1 WHERE id = ? AND session_id = ? AND removed = 0;`,
		markerID, sessionID)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return fmt.Errorf("marker %d not found in session %s", markerID, sessionID)
	}
	if _, err := tx.Exec(`UPDATE samples SET marker_id = NULL, marker_label = '' WHERE marker_id = ? AND session_id = ?;`,
		markerID, sessionID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE events SET marker_id = NULL, marker_label = '' WHERE marker_id = ? AND session_id = ?;`,
		markerID, sessionID); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertSample incrementally persists one Sample and updates session counters atomically.
func (s *Store) InsertSample(sessionID string, smp network.Sample) error {
	wJSON, err := json.Marshal(smp.Wireless)
	if err != nil {
		return err
	}
	pJSON, err := json.Marshal(smp.Perf)
	if err != nil {
		return err
	}

	var markerID any
	if smp.MarkerID > 0 {
		markerID = smp.MarkerID
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.Exec(`
		INSERT INTO samples (
			session_id, seq, timestamp, elapsed_ms, marker_id, marker_label, interface_name,
			connectivity, rssi_dbm, rssi_status, gw_rtt_ms, gw_status, ext_rtt_ms, ext_status,
			dns_rtt_ms, dns_status, bssid, ssid, delayed, missed_before, is_demo, raw_identifiers,
			wireless_json, perf_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		sessionID,
		smp.Seq,
		smp.Timestamp.UTC().Format(time.RFC3339Nano),
		smp.ElapsedMs,
		markerID,
		smp.MarkerLabel,
		smp.InterfaceName,
		string(smp.Connectivity),
		nullableInt(smp.Wireless.RSSI),
		string(smp.Wireless.RSSI.Status),
		nullableFloat(smp.Perf.GatewayRTT),
		string(smp.Perf.GatewayRTT.Status),
		nullableFloat(smp.Perf.ExternalRTT),
		string(smp.Perf.ExternalRTT.Status),
		nullableFloat(smp.Perf.DNSRTT),
		string(smp.Perf.DNSRTT.Status),
		smp.Wireless.BSSID.Value,
		smp.Wireless.SSID.Value,
		boolInt(smp.Delayed),
		smp.MissedBefore,
		boolInt(smp.IsDemo),
		boolInt(smp.RawIdentifiers),
		string(wJSON),
		string(pJSON),
	)
	if err != nil {
		return err
	}

	_, err = tx.Exec(`
		UPDATE sessions
		SET sample_count = sample_count + 1,
		    duration_ms = CASE WHEN ? > duration_ms THEN ? ELSE duration_ms END,
		    missed_ticks = missed_ticks + ?,
		    interface_name = CASE WHEN interface_name = '' THEN ? ELSE interface_name END
		WHERE id = ?;`,
		smp.ElapsedMs, smp.ElapsedMs, smp.MissedBefore, smp.InterfaceName, sessionID,
	)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// InsertEvent persists a single Event incrementally.
func (s *Store) InsertEvent(ev network.Event) error {
	var markerID any
	if ev.MarkerID > 0 {
		markerID = ev.MarkerID
	}
	_, err := s.db.Exec(`
		INSERT INTO events (
			session_id, timestamp, elapsed_ms, severity, type, message,
			observation, explanation, marker_id, marker_label, duration_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		ev.SessionID,
		ev.Timestamp.UTC().Format(time.RFC3339Nano),
		ev.ElapsedMs,
		string(ev.Severity),
		ev.Type,
		ev.Message,
		ev.Observation,
		ev.Explanation,
		markerID,
		ev.MarkerLabel,
		ev.DurationMs,
	)
	return err
}

// ListSessions returns sessions ordered newest first.
func (s *Store) ListSessions(limit int) ([]network.Session, error) {
	query := `
		SELECT id, name, mode, status, is_demo, raw_identifiers, interface_name,
		       os, arch, app_version, started_at, ended_at, duration_ms, sample_count, missed_ticks
		FROM sessions
		ORDER BY started_at DESC, rowid DESC`
	if limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := s.db.Query(query + ";")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []network.Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// ResolveSession resolves "latest", "previous", exact ID, unique ID prefix, or session name.
func (s *Store) ResolveSession(ref string) (network.Session, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.EqualFold(ref, "latest") {
		list, err := s.ListSessions(1)
		if err != nil {
			return network.Session{}, err
		}
		if len(list) == 0 {
			return network.Session{}, ErrSessionNotFound
		}
		return list[0], nil
	}
	if strings.EqualFold(ref, "previous") {
		list, err := s.ListSessions(2)
		if err != nil {
			return network.Session{}, err
		}
		if len(list) < 2 {
			return network.Session{}, ErrSessionNotFound
		}
		return list[1], nil
	}

	// Exact ID match
	row := s.db.QueryRow(`
		SELECT id, name, mode, status, is_demo, raw_identifiers, interface_name,
		       os, arch, app_version, started_at, ended_at, duration_ms, sample_count, missed_ticks
		FROM sessions WHERE id = ?;`, ref)
	if sess, err := scanSession(row); err == nil {
		return sess, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return network.Session{}, err
	}

	// Exact Name match (newest)
	row = s.db.QueryRow(`
		SELECT id, name, mode, status, is_demo, raw_identifiers, interface_name,
		       os, arch, app_version, started_at, ended_at, duration_ms, sample_count, missed_ticks
		FROM sessions WHERE name = ? ORDER BY started_at DESC, rowid DESC LIMIT 1;`, ref)
	if sess, err := scanSession(row); err == nil {
		return sess, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return network.Session{}, err
	}

	// Unique ID prefix match
	rows, err := s.db.Query(`
		SELECT id, name, mode, status, is_demo, raw_identifiers, interface_name,
		       os, arch, app_version, started_at, ended_at, duration_ms, sample_count, missed_ticks
		FROM sessions WHERE id LIKE ? ORDER BY started_at DESC LIMIT 2;`, ref+"%")
	if err != nil {
		return network.Session{}, err
	}
	defer rows.Close()
	var matches []network.Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return network.Session{}, err
		}
		matches = append(matches, sess)
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return network.Session{}, fmt.Errorf("%w: %q", ErrAmbiguousID, ref)
	}
	return network.Session{}, fmt.Errorf("%w: %q", ErrSessionNotFound, ref)
}

// GetSessionData loads the complete SessionData bundle for replay, statistics, comparison, and export.
func (s *Store) GetSessionData(ref string) (network.SessionData, error) {
	sess, err := s.ResolveSession(ref)
	if err != nil {
		return network.SessionData{}, err
	}

	data := network.SessionData{Session: sess}

	var cfgJSON sql.NullString
	_ = s.db.QueryRow(`SELECT config_json FROM session_configs WHERE session_id = ?;`, sess.ID).Scan(&cfgJSON)
	if cfgJSON.Valid && cfgJSON.String != "" {
		_ = json.Unmarshal([]byte(cfgJSON.String), &data.Config)
	}

	var capsJSON sql.NullString
	_ = s.db.QueryRow(`SELECT report_json FROM capabilities WHERE session_id = ?;`, sess.ID).Scan(&capsJSON)
	if capsJSON.Valid && capsJSON.String != "" {
		_ = json.Unmarshal([]byte(capsJSON.String), &data.Capabilities)
	}

	mRows, err := s.db.Query(`
		SELECT id, session_id, label, visit_index, started_at, ended_at, elapsed_start_ms, elapsed_end_ms, removed
		FROM location_markers WHERE session_id = ? AND removed = 0 ORDER BY id ASC;`, sess.ID)
	if err != nil {
		return network.SessionData{}, err
	}
	for mRows.Next() {
		var m network.LocationMarker
		var stStr string
		var endStr sql.NullString
		var endEl sql.NullInt64
		var rem int
		if err := mRows.Scan(&m.ID, &m.SessionID, &m.Label, &m.VisitIndex, &stStr, &endStr, &m.ElapsedStartMs, &endEl, &rem); err != nil {
			_ = mRows.Close()
			return network.SessionData{}, err
		}
		m.StartedAt, _ = time.Parse(time.RFC3339Nano, stStr)
		if endStr.Valid && endStr.String != "" {
			if t, err := time.Parse(time.RFC3339Nano, endStr.String); err == nil {
				m.EndedAt = &t
			}
		}
		if endEl.Valid {
			v := endEl.Int64
			m.ElapsedEndMs = &v
		}
		m.Removed = rem != 0
		data.Markers = append(data.Markers, m)
	}
	_ = mRows.Close()

	sRows, err := s.db.Query(`
		SELECT seq, timestamp, elapsed_ms, marker_id, marker_label, interface_name, connectivity,
		       delayed, missed_before, is_demo, raw_identifiers, wireless_json, perf_json
		FROM samples WHERE session_id = ? ORDER BY seq ASC;`, sess.ID)
	if err != nil {
		return network.SessionData{}, err
	}
	for sRows.Next() {
		var smp network.Sample
		var tsStr, connStr, wJSON, pJSON string
		var markerID sql.NullInt64
		var delayed, isDemo, rawIDs int
		if err := sRows.Scan(
			&smp.Seq, &tsStr, &smp.ElapsedMs, &markerID, &smp.MarkerLabel, &smp.InterfaceName,
			&connStr, &delayed, &smp.MissedBefore, &isDemo, &rawIDs, &wJSON, &pJSON,
		); err != nil {
			_ = sRows.Close()
			return network.SessionData{}, err
		}
		smp.Timestamp, _ = time.Parse(time.RFC3339Nano, tsStr)
		if markerID.Valid {
			smp.MarkerID = markerID.Int64
		}
		smp.Connectivity = network.ConnectivityStatus(connStr)
		smp.Delayed = delayed != 0
		smp.IsDemo = isDemo != 0
		smp.RawIdentifiers = rawIDs != 0
		_ = json.Unmarshal([]byte(wJSON), &smp.Wireless)
		_ = json.Unmarshal([]byte(pJSON), &smp.Perf)
		data.Samples = append(data.Samples, smp)
	}
	_ = sRows.Close()

	eRows, err := s.db.Query(`
		SELECT id, session_id, timestamp, elapsed_ms, severity, type, message,
		       observation, explanation, marker_id, marker_label, duration_ms
		FROM events WHERE session_id = ? ORDER BY elapsed_ms ASC, id ASC;`, sess.ID)
	if err != nil {
		return network.SessionData{}, err
	}
	for eRows.Next() {
		var ev network.Event
		var tsStr, sevStr string
		var markerID sql.NullInt64
		if err := eRows.Scan(
			&ev.ID, &ev.SessionID, &tsStr, &ev.ElapsedMs, &sevStr, &ev.Type, &ev.Message,
			&ev.Observation, &ev.Explanation, &markerID, &ev.MarkerLabel, &ev.DurationMs,
		); err != nil {
			_ = eRows.Close()
			return network.SessionData{}, err
		}
		ev.Timestamp, _ = time.Parse(time.RFC3339Nano, tsStr)
		ev.Severity = network.EventSeverity(sevStr)
		if markerID.Valid {
			ev.MarkerID = markerID.Int64
		}
		data.Events = append(data.Events, ev)
	}
	_ = eRows.Close()

	return data, nil
}

// DeleteSession deletes a session and all associated child rows via CASCADE.
func (s *Store) DeleteSession(ref string) (network.Session, error) {
	sess, err := s.ResolveSession(ref)
	if err != nil {
		return network.Session{}, err
	}
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE id = ?;`, sess.ID); err != nil {
		return network.Session{}, err
	}
	return sess, nil
}

// PruneOlderThan removes finished/interrupted sessions started before cutoff and returns count deleted.
func (s *Store) PruneOlderThan(cutoff time.Time) (int64, error) {
	res, err := s.db.Exec(`
		DELETE FROM sessions
		WHERE status NOT IN ('recording', 'paused') AND started_at < ?;`,
		cutoff.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

type scanner interface {
	Scan(dest ...any) error
}

func scanSession(sc scanner) (network.Session, error) {
	var sess network.Session
	var modeStr, statusStr, startedStr string
	var endedStr sql.NullString
	var isDemo, rawIDs int
	err := sc.Scan(
		&sess.ID,
		&sess.Name,
		&modeStr,
		&statusStr,
		&isDemo,
		&rawIDs,
		&sess.InterfaceName,
		&sess.OS,
		&sess.Arch,
		&sess.AppVersion,
		&startedStr,
		&endedStr,
		&sess.DurationMs,
		&sess.SampleCount,
		&sess.MissedTicks,
	)
	if err != nil {
		return network.Session{}, err
	}
	sess.Mode = network.SessionMode(modeStr)
	sess.Status = network.SessionStatus(statusStr)
	sess.IsDemo = isDemo != 0
	sess.RawIdentifiers = rawIDs != 0
	sess.StartedAt, _ = time.Parse(time.RFC3339Nano, startedStr)
	if endedStr.Valid && endedStr.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, endedStr.String); err == nil {
			sess.EndedAt = &t
		}
	}
	return sess, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func formatOptTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func nullableInt(m network.IntMetric) any {
	if !m.Status.IsAvailable() {
		return nil
	}
	return m.Value
}

func nullableFloat(m network.FloatMetric) any {
	if !m.Status.IsAvailable() {
		return nil
	}
	return m.Value
}

// InsertPolicyAudit persists a sanitized transparency.AuditReport in SQLite.
func (s *Store) InsertPolicyAudit(rep transparency.AuditReport) error {
	raw, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO policy_audits(id, timestamp, network_label, interface_name, policy_fingerprint, raw_identifiers, report_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?);`,
		rep.ID,
		rep.Timestamp.UTC().Format(time.RFC3339Nano),
		rep.NetworkLabel,
		rep.InterfaceName,
		rep.PolicyFingerprint,
		boolInt(rep.RawIdentifiers),
		string(raw),
	)
	return err
}

// ListPolicyAudits returns recent stored policy audits newest-first.
func (s *Store) ListPolicyAudits(limit int) ([]transparency.AuditReport, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT report_json FROM policy_audits ORDER BY timestamp DESC LIMIT ?;`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []transparency.AuditReport
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var rep transparency.AuditReport
		if err := json.Unmarshal([]byte(raw), &rep); err == nil {
			out = append(out, rep)
		}
	}
	return out, rows.Err()
}

// GetPolicyAudit resolves a policy audit by exact ID, prefix, 'latest', or 'previous'.
func (s *Store) GetPolicyAudit(idOrAlias string) (transparency.AuditReport, error) {
	key := strings.TrimSpace(idOrAlias)
	if key == "" || strings.EqualFold(key, "latest") {
		list, err := s.ListPolicyAudits(1)
		if err != nil {
			return transparency.AuditReport{}, err
		}
		if len(list) == 0 {
			return transparency.AuditReport{}, ErrSessionNotFound
		}
		return list[0], nil
	}
	if strings.EqualFold(key, "previous") {
		list, err := s.ListPolicyAudits(2)
		if err != nil {
			return transparency.AuditReport{}, err
		}
		if len(list) < 2 {
			return transparency.AuditReport{}, ErrSessionNotFound
		}
		return list[1], nil
	}
	var raw string
	err := s.db.QueryRow(`SELECT report_json FROM policy_audits WHERE id = ?;`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		rows, qErr := s.db.Query(`SELECT report_json FROM policy_audits WHERE id LIKE ? ORDER BY timestamp DESC LIMIT 2;`, key+"%")
		if qErr != nil {
			return transparency.AuditReport{}, qErr
		}
		defer rows.Close()
		var matches []string
		for rows.Next() {
			var r string
			if err := rows.Scan(&r); err == nil {
				matches = append(matches, r)
			}
		}
		if len(matches) == 0 {
			return transparency.AuditReport{}, ErrSessionNotFound
		}
		if len(matches) > 1 {
			return transparency.AuditReport{}, ErrAmbiguousID
		}
		raw = matches[0]
	} else if err != nil {
		return transparency.AuditReport{}, err
	}
	var rep transparency.AuditReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		return transparency.AuditReport{}, err
	}
	return rep, nil
}
