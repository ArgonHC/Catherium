// Package store opens Catherium's SQLite database and migrates its schema.
//
// SQLite runs in WAL mode with synchronous=FULL, foreign keys on and a busy
// timeout, through the pure-Go driver modernc.org/sqlite (no CGO).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// FileName is the database file inside the data directory.
const FileName = "catherium.db"

// DB wraps *sql.DB.
type DB struct {
	*sql.DB
	Path string
}

// Open opens (and creates) the database in dir. readOnly opens it for
// inspection by the CLI while the service runs.
func Open(dir string, readOnly bool) (*DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, FileName)
	dsn := "file:" + p + "?_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_txlock=immediate"
	if readOnly {
		dsn = "file:" + p + "?mode=ro&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One writer at a time avoids SQLITE_BUSY storms; reads are cheap.
	db.SetMaxOpenConns(4)
	db.SetConnMaxIdleTime(5 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", p, err)
	}
	if !readOnly {
		os.Chmod(p, 0o600)
	}
	return &DB{DB: db, Path: p}, nil
}

// Tx runs fn in a transaction and commits it if fn returns nil.
func (d *DB) Tx(fn func(tx *sql.Tx) error) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// SchemaVersion returns the applied schema version (0 = empty database).
func (d *DB) SchemaVersion() (int, error) {
	var v int
	err := d.QueryRow(`PRAGMA user_version`).Scan(&v)
	return v, err
}

// Migrate applies all pending migrations.
func (d *DB) Migrate() error {
	cur, err := d.SchemaVersion()
	if err != nil {
		return err
	}
	if cur > len(migrations) {
		return fmt.Errorf("database schema %d is newer than this binary supports (%d): downgrade not possible", cur, len(migrations))
	}
	for i := cur; i < len(migrations); i++ {
		err := d.Tx(func(tx *sql.Tx) error {
			if _, err := tx.Exec(migrations[i]); err != nil {
				return fmt.Errorf("migration %d: %w", i+1, err)
			}
			_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, i+1))
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// CheckSchema returns an error if migrations are pending.
func (d *DB) CheckSchema() error {
	cur, err := d.SchemaVersion()
	if err != nil {
		return err
	}
	if cur != len(migrations) {
		return fmt.Errorf("database schema is %d, expected %d: run 'catherium migrate'", cur, len(migrations))
	}
	return nil
}

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("not found")

// NotFound maps sql.ErrNoRows to ErrNotFound.
func NotFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// migrations are applied in order; never edit a released migration.
var migrations = []string{
	// 1: initial schema (v0.1)
	`
CREATE TABLE meta (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
) STRICT;

CREATE TABLE keyslots (
	id      TEXT PRIMARY KEY,
	kind    TEXT NOT NULL,
	label   TEXT NOT NULL,
	data    TEXT NOT NULL,
	created INTEGER NOT NULL
) STRICT;

CREATE TABLE users (
	id                   TEXT PRIMARY KEY,
	username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
	password_hash        TEXT NOT NULL,
	totp_secret          BLOB,
	totp_enabled         INTEGER NOT NULL DEFAULT 0,
	totp_last_step       INTEGER NOT NULL DEFAULT 0,
	recovery_hashes      TEXT NOT NULL DEFAULT '[]',
	must_change_password INTEGER NOT NULL DEFAULT 0,
	disabled             INTEGER NOT NULL DEFAULT 0,
	failed_logins        INTEGER NOT NULL DEFAULT 0,
	locked_until         INTEGER NOT NULL DEFAULT 0,
	created              INTEGER NOT NULL,
	last_login           INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE audit (
	seq    INTEGER PRIMARY KEY,
	ts     INTEGER NOT NULL,
	actor  TEXT NOT NULL,
	ip     TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL,
	detail TEXT NOT NULL,
	result TEXT NOT NULL,
	prev   TEXT NOT NULL,
	mac    TEXT NOT NULL
) STRICT;
CREATE INDEX audit_ts ON audit(ts);

CREATE TABLE systems (
	id              TEXT PRIMARY KEY,
	name            TEXT NOT NULL UNIQUE COLLATE NOCASE,
	address         TEXT NOT NULL,
	port            INTEGER NOT NULL DEFAULT 22,
	username        TEXT NOT NULL,
	auth_method     TEXT NOT NULL,
	secret          BLOB,
	host_key        TEXT NOT NULL DEFAULT '',
	host_key_status TEXT NOT NULL DEFAULT 'unknown',
	pending_key     TEXT NOT NULL DEFAULT '',
	tags            TEXT NOT NULL DEFAULT '',
	notes           TEXT NOT NULL DEFAULT '',
	enabled         INTEGER NOT NULL DEFAULT 1,
	facts           TEXT NOT NULL DEFAULT '{}',
	facts_at        INTEGER NOT NULL DEFAULT 0,
	last_seen       INTEGER NOT NULL DEFAULT 0,
	last_error      TEXT NOT NULL DEFAULT '',
	last_error_at   INTEGER NOT NULL DEFAULT 0,
	created         INTEGER NOT NULL,
	updated         INTEGER NOT NULL
) STRICT;

CREATE TABLE metrics (
	system_id  TEXT NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
	ts         INTEGER NOT NULL,
	cpu        REAL,
	mem_used   INTEGER,
	mem_total  INTEGER,
	swap_used  INTEGER,
	swap_total INTEGER,
	load1      REAL,
	load5      REAL,
	load15     REAL,
	disk_used  INTEGER,
	disk_total INTEGER,
	net_rx     REAL,
	net_tx     REAL,
	uptime     INTEGER,
	time_off   REAL,
	PRIMARY KEY (system_id, ts)
) STRICT, WITHOUT ROWID;
`,
}
