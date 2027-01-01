package storage

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Jamels/netwatch/internal/diagnose/diagnostics"
	_ "modernc.org/sqlite"
)

type Settings struct {
	Target    string `json:"target,omitempty"`
	Timeout   int    `json:"timeout_seconds"`
	Raw       bool   `json:"retain_raw_metadata"`
	Theme     string `json:"theme"`
	Retention int    `json:"retention_days"`
}

func Defaults() Settings { return Settings{Timeout: 5, Theme: "grid", Retention: 30} }

type Store struct {
	db     *sql.DB
	Dir    string
	Secret []byte
}

func Directory() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "linux" {
		if v := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(v) {
			base = v
		} else if home, e := os.UserHomeDir(); e == nil {
			base = filepath.Join(home, ".local", "share")
		}
	}
	return filepath.Join(base, "netwatch", "diagnostics"), nil
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "sessions.sqlite3")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	err = f.Chmod(0600)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var schema int
	if err = db.QueryRow("PRAGMA user_version").Scan(&schema); err != nil || schema > 1 {
		_ = db.Close()
		return nil, errors.New("unsupported or unreadable storage schema")
	}
	const schemaSQL = `
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, started TEXT NOT NULL, label TEXT NOT NULL, partial INTEGER NOT NULL, payload BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_recent ON sessions(started DESC);
PRAGMA user_version = 1;
`
	if _, err = db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err = db.Exec("INSERT OR IGNORE INTO settings VALUES ('comparison_secret',?)", secret); err == nil {
		err = db.QueryRow("SELECT value FROM settings WHERE key='comparison_secret'").Scan(&secret)
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db, dir, secret}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func ID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *Store) Save(record diagnostics.Session, raw bool) error {
	if !raw {
		friendly := record.FriendlyNetwork
		record = record.Redacted()
		record.FriendlyNetwork = friendly
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO sessions VALUES (?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
		partial=excluded.partial,
		payload=CASE WHEN json_type(CAST(sessions.payload AS TEXT),'$.friendly_network')='text'
			THEN json_set(CAST(excluded.payload AS TEXT),'$.friendly_network',json_extract(CAST(sessions.payload AS TEXT),'$.friendly_network'))
			ELSE excluded.payload END`,
		record.ID, record.Started.UTC().Format(time.RFC3339Nano), record.Label, record.Partial, payload)
	return err
}

type Row struct {
	ID, Label, Date string
	FriendlyNetwork string `json:"-"`
	Partial         bool
}

func (s *Store) List() ([]Row, error) {
	rows, err := s.db.Query("SELECT id,label,started,partial,COALESCE(json_extract(CAST(payload AS TEXT),'$.friendly_network'),'') FROM sessions ORDER BY started DESC LIMIT 1000")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Row{}
	for rows.Next() {
		var r Row
		if err = rows.Scan(&r.ID, &r.Label, &r.Date, &r.Partial, &r.FriendlyNetwork); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) Get(id string) (diagnostics.Session, error) {
	var result diagnostics.Session
	var data []byte
	err := s.db.QueryRow("SELECT label,payload FROM sessions WHERE id=?", id).Scan(&result.Label, &data)
	if err != nil {
		return result, err
	}
	label := result.Label
	err = json.Unmarshal(data, &result)
	result.Label = label
	return result, err
}

func (s *Store) Rename(id, label string) error {
	label = strings.TrimSpace(diagnostics.Clean(label, 80))
	if label == "" {
		return errors.New("label is required")
	}
	_, err := s.db.Exec("UPDATE sessions SET label=? WHERE id=?", label, id)
	return err
}

func (s *Store) NameNetwork(id, name string) error {
	name = strings.TrimSpace(diagnostics.Clean(name, 80))
	_, err := s.db.Exec("UPDATE sessions SET payload=json_set(CAST(payload AS TEXT),'$.friendly_network',?) WHERE id=?", name, id)
	return err
}

func (s *Store) Delete(id string) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE id=?", id)
	return err
}

func (s *Store) Prune(days int) error {
	if days <= 0 {
		return nil
	}
	_, err := s.db.Exec("DELETE FROM sessions WHERE started < ?", time.Now().UTC().AddDate(0, 0, -days).Format(time.RFC3339Nano))
	return err
}

func (s *Store) Settings() (Settings, error) {
	cfg := Defaults()
	var data []byte
	err := s.db.QueryRow("SELECT value FROM settings WHERE key='configuration'").Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	return cfg, json.Unmarshal(data, &cfg)
}

func (s *Store) SetSettings(cfg Settings) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("INSERT OR REPLACE INTO settings VALUES ('configuration',?)", data)
	return err
}

func WriteNew(path string, write func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = write(f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("could not write report: %w", err)
	}
	return nil
}
