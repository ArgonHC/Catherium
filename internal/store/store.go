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
	// 2: monitoring, SNMP and notifications (v0.2)
	`
ALTER TABLE metrics ADD COLUMN disk_read REAL;
ALTER TABLE metrics ADD COLUMN disk_write REAL;

ALTER TABLE systems ADD COLUMN ssh_enabled  INTEGER NOT NULL DEFAULT 1;
ALTER TABLE systems ADD COLUMN snmp_version TEXT NOT NULL DEFAULT '';
ALTER TABLE systems ADD COLUMN snmp_port    INTEGER NOT NULL DEFAULT 161;
ALTER TABLE systems ADD COLUMN snmp_secret  BLOB;
ALTER TABLE systems ADD COLUMN snmp_data    TEXT NOT NULL DEFAULT '{}';
ALTER TABLE systems ADD COLUMN snmp_at      INTEGER NOT NULL DEFAULT 0;
ALTER TABLE systems ADD COLUMN snmp_error   TEXT NOT NULL DEFAULT '';

-- Per-object time series: network interfaces (a = rx, b = tx bytes/s),
-- block devices (a = read, b = write bytes/s, c = busy %), temperatures
-- (a = degrees Celsius), fans (a = rpm), volumes (a = used %).
CREATE TABLE series (
	system_id TEXT NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
	kind      TEXT NOT NULL,
	name      TEXT NOT NULL,
	ts        INTEGER NOT NULL,
	a         REAL,
	b         REAL,
	c         REAL,
	PRIMARY KEY (system_id, kind, name, ts)
) STRICT, WITHOUT ROWID;

-- Aggregates of metrics and series: res = 300 (5 minutes) or 3600 (1 hour).
-- For metrics, kind is "sys" and name the metric (cpu, mem, swap, load,
-- disk, net, io, timeoff).
CREATE TABLE rollups (
	system_id TEXT NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
	res       INTEGER NOT NULL,
	kind      TEXT NOT NULL,
	name      TEXT NOT NULL,
	bucket    INTEGER NOT NULL,
	n         INTEGER NOT NULL,
	a_avg     REAL, a_max REAL,
	b_avg     REAL, b_max REAL,
	c_avg     REAL, c_max REAL,
	PRIMARY KEY (system_id, res, kind, name, bucket)
) STRICT, WITHOUT ROWID;

CREATE TABLE notify_targets (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
	kind       TEXT NOT NULL,
	config     BLOB NOT NULL,
	enabled    INTEGER NOT NULL DEFAULT 1,
	last_ok    INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	last_error_at INTEGER NOT NULL DEFAULT 0,
	created    INTEGER NOT NULL
) STRICT;

CREATE TABLE notify_rules (
	id           TEXT PRIMARY KEY,
	name         TEXT NOT NULL UNIQUE COLLATE NOCASE,
	enabled      INTEGER NOT NULL DEFAULT 1,
	events       TEXT NOT NULL,
	scope        TEXT NOT NULL DEFAULT '',
	min_severity TEXT NOT NULL DEFAULT 'warning',
	targets      TEXT NOT NULL,
	on_resolve   INTEGER NOT NULL DEFAULT 1,
	repeat_hours INTEGER NOT NULL DEFAULT 0,
	created      INTEGER NOT NULL
) STRICT;

CREATE TABLE alerts (
	id         INTEGER PRIMARY KEY,
	system_id  TEXT NOT NULL DEFAULT '',
	event      TEXT NOT NULL,
	key        TEXT NOT NULL,
	severity   TEXT NOT NULL,
	state      TEXT NOT NULL,
	summary    TEXT NOT NULL,
	detail     TEXT NOT NULL DEFAULT '',
	started    INTEGER NOT NULL,
	updated    INTEGER NOT NULL,
	resolved   INTEGER NOT NULL DEFAULT 0,
	notified   INTEGER NOT NULL DEFAULT 0,
	acked_by   TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE UNIQUE INDEX alerts_open ON alerts(system_id, event, key) WHERE state = 'firing';
CREATE INDEX alerts_started ON alerts(started);

CREATE TABLE notify_log (
	id        INTEGER PRIMARY KEY,
	ts        INTEGER NOT NULL,
	target_id TEXT NOT NULL,
	rule_id   TEXT NOT NULL DEFAULT '',
	alert_id  INTEGER NOT NULL DEFAULT 0,
	subject   TEXT NOT NULL,
	ok        INTEGER NOT NULL,
	error     TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX notify_log_ts ON notify_log(ts);
`,
	// 3: syslog (v0.3)
	`
CREATE TABLE syslog (
	id        INTEGER PRIMARY KEY,
	received  INTEGER NOT NULL,
	ts        INTEGER NOT NULL DEFAULT 0,
	system_id TEXT NOT NULL DEFAULT '',
	source    TEXT NOT NULL,
	host      TEXT NOT NULL DEFAULT '',
	facility  INTEGER NOT NULL,
	severity  INTEGER NOT NULL,
	app       TEXT NOT NULL DEFAULT '',
	msg       TEXT NOT NULL
) STRICT;
CREATE INDEX syslog_received ON syslog(received);
CREATE INDEX syslog_system ON syslog(system_id, received);
`,
	// 4: package updates, jobs and transfers (v0.4)
	`
CREATE TABLE updates (
	system_id TEXT PRIMARY KEY REFERENCES systems(id) ON DELETE CASCADE,
	checked   INTEGER NOT NULL,
	manager   TEXT NOT NULL DEFAULT '',
	packages  TEXT NOT NULL DEFAULT '[]',
	total     INTEGER NOT NULL DEFAULT 0,
	security  INTEGER NOT NULL DEFAULT 0,
	reboot    INTEGER NOT NULL DEFAULT 0,
	wrapper   INTEGER NOT NULL DEFAULT 0,
	error     TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE TABLE jobs (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL UNIQUE,
	kind       TEXT NOT NULL,
	spec       TEXT NOT NULL,
	targets    TEXT NOT NULL DEFAULT '{}',
	schedule   TEXT NOT NULL DEFAULT '',
	timeout    INTEGER NOT NULL,
	enabled    INTEGER NOT NULL DEFAULT 1,
	created    INTEGER NOT NULL,
	updated    INTEGER NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	next_run   INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE job_runs (
	id       INTEGER PRIMARY KEY,
	job_id   TEXT NOT NULL DEFAULT '',
	name     TEXT NOT NULL,
	kind     TEXT NOT NULL,
	spec     TEXT NOT NULL,
	trigger  TEXT NOT NULL,
	actor    TEXT NOT NULL DEFAULT '',
	started  INTEGER NOT NULL,
	finished INTEGER NOT NULL DEFAULT 0,
	status   TEXT NOT NULL
) STRICT;
CREATE INDEX job_runs_job ON job_runs(job_id, id);
CREATE INDEX job_runs_started ON job_runs(started);
CREATE TABLE job_results (
	run_id    INTEGER NOT NULL REFERENCES job_runs(id) ON DELETE CASCADE,
	system_id TEXT NOT NULL,
	name      TEXT NOT NULL,
	started   INTEGER NOT NULL DEFAULT 0,
	finished  INTEGER NOT NULL DEFAULT 0,
	status    TEXT NOT NULL,
	exit_code INTEGER NOT NULL DEFAULT 0,
	output    TEXT NOT NULL DEFAULT '',
	error     TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (run_id, system_id)
) STRICT;
`,
	// 5: passkeys and API tokens (v0.5)
	`
CREATE TABLE webauthn_credentials (
	id         BLOB PRIMARY KEY,
	user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	public_key BLOB NOT NULL,
	alg        INTEGER NOT NULL,
	sign_count INTEGER NOT NULL DEFAULT 0,
	aaguid     TEXT NOT NULL DEFAULT '',
	backup     INTEGER NOT NULL DEFAULT 0,
	created    INTEGER NOT NULL,
	last_used  INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX webauthn_user ON webauthn_credentials(user_id);
CREATE TABLE api_tokens (
	id        TEXT PRIMARY KEY,
	user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name      TEXT NOT NULL,
	hash      BLOB NOT NULL,
	scope     TEXT NOT NULL,
	created   INTEGER NOT NULL,
	expires   INTEGER NOT NULL DEFAULT 0,
	last_used INTEGER NOT NULL DEFAULT 0,
	last_ip   TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX api_tokens_user ON api_tokens(user_id);
`,
}
