# Architecture

Catherium is a single Go binary (`cmd/catherium`) with an embedded web UI,
a SQLite database, an SSH client and an SNMP client. It has no agent and
no external services.

```
 Browser ──HTTPS──▶ web (html/template, SSE) ──▶ core ──▶ store (SQLite, WAL)
                                                  │  └──▶ keystore (master key in memory)
                                                  ▼
                       collect (scheduler, workers) ──▶ sshx (pool, host key pinning) ──SSH──▶ systems
                              │                      └────▶ snmp (v2c/v3) ─────────────UDP 161──▶ NAS, switches
                              ▼ after every round
                       monitor (alert rules) ──▶ notify ──▶ SMTP, webhooks, ntfy, Gotify
```

## Packages

| Package | Responsibility |
|---|---|
| `internal/config` | TOML configuration with defaults and validation (unknown keys are errors) |
| `internal/store` | SQLite (pure Go, `modernc.org/sqlite`), migrations via `PRAGMA user_version`, STRICT tables |
| `internal/keystore` | master key, key slots (passphrase/Argon2id, recovery key, systemd credential), AES-256-GCM envelopes |
| `internal/auth` | Argon2id password hashes, TOTP (RFC 6238) with replay protection, recovery codes, rate limiter |
| `internal/core` | business logic: setup, unseal, users, systems, host keys, settings, metrics, HMAC-chained audit log |
| `internal/sshx` | SSH connection pool: pinned host keys and algorithms, keepalive, command timeout, output limit |
| `internal/collect` | polling scheduler and POSIX/BusyBox scripts with parsers for `/proc`, `ip`, `ifconfig`, `df`, `resolv.conf`, NTP configs |
| `internal/snmp` | SNMP v2c/v3 client (gosnmp): standard MIBs and the QNAP NAS-MIB |
| `internal/monitor` | alert evaluation against thresholds, dispatch to rules and targets with retries |
| `internal/notify` | delivery: SMTP (STARTTLS/TLS), webhooks (JSON/Slack/Discord, HMAC), ntfy, Gotify |
| `internal/syslog` | syslog receiver: UDP/TCP/TLS listeners, RFC 5424/3164 parser, rate limit, batched writes |
| `internal/pkgmgr` | `catherium-pkg` (the root-owned update helper, embedded), its sudo setup command and the parser of its output |
| `internal/jobs` | job runner: scheduled jobs, update checks, command/update/reboot runs, relay and direct (rsync) transfers |
| `internal/cron` | five-field cron expressions and next-run computation |
| `internal/diag` | network tools: validated ping/traceroute/DNS/port scripts for systems, DNS/port/TLS checks on Catherium |
| `internal/onboard` | the copy-and-paste setup and removal commands |
| `internal/tlscert` | bootstrap certificate, import and validation, hot reload, tls-alpn-01 responder hook |
| `internal/certacme` | ACME client (RFC 8555, `golang.org/x/crypto/acme`): account, order, http-01/tls-alpn-01, renewal loop |
| `internal/backup` | scheduled `VACUUM INTO` backups, retention, listing |
| `internal/spool` | temporary directory: checks, free-space guard, cleanup of `catherium-*` files |
| `internal/webauthn` | passkeys: minimal CBOR decoder, COSE keys (EdDSA, ES256, RS256), registration and assertion verification |
| `internal/selfupdate` | GitHub release check |
| `internal/web` | HTTP handlers, sessions, CSRF, security headers, templates, static files |
| `internal/app` | wiring for `serve`: app key, auto-unseal, listeners, maintenance, `sd_notify` |
| `internal/cli` | command line |

## Keys

```
unseal passphrase ──Argon2id──▶ KEK ─┐
recovery key ──────────HKDF──▶ KEK ─┼─▶ unwraps master key (memory only)
systemd credential ────HKDF──▶ KEK ─┘        │
                                              ├─ SubKey("ssh-identity")  → Catherium's Ed25519 private key
                                              ├─ SubKey("system-secret") → per-system passwords / private keys
                                              └─ copy of the app key (for recover-app-key)

app key (systemd credential) ─▶ TOTP secrets, TLS private key, audit MAC key,
                                SNMP credentials, notification target secrets
```

SNMP credentials and notification secrets use the app key on purpose: SNMP
polling, alert evaluation and notifications must keep working while
Catherium is sealed (for example after a reboot without auto-unseal), and
the alert "Catherium is sealed" must be deliverable. SNMP credentials are
read-only community strings or users; SSH credentials, which can log in to
systems, stay under the master key.

The master key never touches the disk. *Seal* wipes it and closes all SSH
connections. Secrets are bound to their record with AES-GCM additional data
(e.g. `system|<id>`), so ciphertexts cannot be swapped between records.

## Data collection

Every `metrics_interval` the scheduler picks enabled systems with a trusted
host key and polls them with `workers` parallel SSH sessions. One command
per poll returns `@@section`-delimited output (`/proc/stat`, `meminfo`,
`loadavg`, `net/dev`, `df`, the remote clock). CPU and network rates are
computed from the delta to the previous sample. The time offset is the
remote time minus the midpoint of the round trip.

Facts (OS, hardware, virtualisation, interfaces with VLANs, DNS and NTP
servers, file systems) are collected after trust and every
`facts_interval`; reverse DNS lookups run on the Catherium host. New
samples are pushed to open dashboards by Server-Sent Events.

Each poll also stores per-interface and per-disk rates in `series`
(interfaces such as `lo`, `veth*` and CNI bridges are skipped; at most 32
names per kind). Every five minutes `Rollup` aggregates finished buckets
into `rollups` with average and maximum: 5-minute buckets from raw data,
hourly buckets from 5-minute buckets, each with its own retention. A graph
reads raw data, 5-minute or hourly rollups depending on the age of the
requested range and is reduced to about 240 points.

SNMP runs in the same round for systems with SNMP enabled, also while
sealed. For SNMP-only systems the SNMP data also produce the regular
sample (CPU, memory, load, uptime, traffic), so they appear on the
dashboard like SSH systems.

## Alerts and notifications

After every round and once a minute the monitor evaluates, per system, the
events it has fresh data for (samples and SNMP data older than 15 minutes
are not used) and reconciles the result with the `alerts` table: a new
condition opens an alert, a higher severity escalates it, a condition that
is gone resolves it. Events without data are left as they are, so a system
that goes down keeps its open disk alert. Each opening, escalation and
resolution is matched against the rules (event pattern, minimum severity,
all systems, a tag or one system); every target receives a message at most
once per change. Deliveries run in the background with two retries (after
30 s and 2 min) and are logged in `notify_log`. Rules can repeat a message
for alerts that are still firing; acknowledged alerts are not repeated.

## Syslog

Listeners hand raw messages to a parser; the sender's address is matched
against a map of system addresses (configured IPs, resolved host names and
the inventory's interface addresses, rebuilt every minute and on unknown
senders at most every 15 s). Unknown senders are dropped unless allowed.
A token bucket per sender (200/s, burst 1000) and a bounded queue protect
the database; a writer stores up to 500 messages per transaction every
500 ms. Messages are pruned hourly after `retain`.

## Web terminal

`POST /systems/{id}/terminal` (CSRF token, step-up authentication) issues a
single-use ticket bound to the web session and the system, valid for one
minute. The page opens `wss://…/terminal/ws?t=<ticket>`; the handler checks
the session, the ticket and the Origin, then opens a separate SSH
connection (not the polling pool) with a pty and a shell. Binary frames
carry terminal data, text frames carry window sizes. A watchdog closes the
terminal after 15 minutes without input, after 8 hours, or when the web
session ends.

## Jobs and updates

The runner ticks every 20 seconds: it starts enabled jobs whose `next_run`
has passed (and computes the next one), starts update checks for systems
whose last check is older than `jobs.update_check` (two at a time) and
prunes old runs hourly. A run resolves its targets, stores a pending result
per system and works on up to `jobs.workers` systems at once; output is
streamed into a tail buffer (`jobs.max_output`) and saved every two seconds
so the run page can show progress. Package operations on one system are
serialised with a per-system lock. Runs that were in progress when
Catherium stopped are marked "interrupted" at the next start.

Update checks and installations run `catherium-pkg` through `sudo -n`. Its
output uses marker lines (`@@version`, `@@manager`, `@@pkg name old new
security`, `@@reboot`) so the parser ignores the package manager's own
messages.

Relay transfers open one SSH session on each system (pooled connections)
and copy the source's stdout to the destination's stdin. Direct transfers
use a fresh Ed25519 key, authorized on the destination with `from=`,
`restrict` and `expiry-time`, and a private known_hosts file with the
destination's pinned host key on the source.

## Web security

- Server-rendered pages, no third-party JavaScript, CSP
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; …`.
- `__Host-catherium` cookie (Secure, HttpOnly, SameSite=Strict), session
  IDs stored hashed, idle and absolute timeouts.
- Every POST needs a per-session CSRF token and a same-origin
  `Sec-Fetch-Site`/`Origin`.
- Login: constant-time comparisons, dummy hash for unknown users, lockout
  per account and rate limiting per address.
- Step-up authentication for sensitive actions (password and TOTP, or a
  passkey, within 5 minutes).
- WebAuthn ceremonies use single-use challenges bound to the session and
  purpose (2 minutes); `static/passkey.js` posts the results as forms with
  the CSRF token.
- The REST API (`/api/v1`) bypasses sessions and CSRF and authenticates only
  `Authorization: Bearer cat_<id>_<secret>`; the secret's SHA-256 is
  compared in constant time.
- File uploads (`POST /systems/{id}/files/upload`) are streamed: the CSRF
  token comes in the query string and the body is not parsed by the
  middleware.

## Database

| Table | Content |
|---|---|
| `meta` | setup state, wrapped keys, SSH identity (encrypted), settings, TLS (key encrypted) |
| `keyslots` | wrapped master key per unlock method |
| `users` | Argon2id hashes, encrypted TOTP secret, recovery code hashes, lockout state |
| `systems` | address, auth method, encrypted secret, pinned host key, facts (JSON) |
| `metrics` | one row per system and sample time (WITHOUT ROWID) |
| `series` | raw per-interface, per-disk, temperature, fan and volume values |
| `rollups` | 5-minute and hourly average/maximum of metrics and series |
| `notify_targets` | name, kind, configuration encrypted with the app key, last result |
| `notify_rules` | events, scope, minimum severity, targets, resolve and repeat options |
| `alerts` | open and resolved alerts (one open alert per system, event and key) |
| `syslog` | received messages (sender, system, facility, severity, program, text) |
| `updates` | last update check per system: package manager, packages (JSON), counts, reboot flag, helper version, error |
| `jobs` | saved jobs: kind, settings (JSON), targets (JSON), cron schedule, time limit, next run |
| `job_runs` | runs of saved and one-off jobs with a copy of their settings, trigger, user and status |
| `job_results` | per-system status, exit code, output and error of a run |
| `notify_log` | delivery attempts (kept 90 days, like resolved alerts) |
| `webauthn_credentials` | passkeys: credential ID, user, COSE public key, algorithm, signature counter |
| `api_tokens` | API tokens: ID, user, name, SHA-256 of the secret, scope, expiry, last use |
| `audit` | actor, action, target, result, HMAC chain |
