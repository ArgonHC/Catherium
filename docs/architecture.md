# Architecture

Catherium is a single Go binary (`cmd/catherium`) with an embedded web UI,
a SQLite database and an SSH client. It has no agent and no external
services.

```
 Browser ──HTTPS──▶ web (html/template, SSE) ──▶ core ──▶ store (SQLite, WAL)
                                                  │  └──▶ keystore (master key in memory)
                                                  ▼
                       collect (scheduler, workers) ──▶ sshx (pool, host key pinning) ──SSH──▶ systems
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
| `internal/onboard` | the copy-and-paste setup and removal commands |
| `internal/tlscert` | bootstrap certificate, import and validation, hot reload |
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

app key (systemd credential) ─▶ TOTP secrets, TLS private key, audit MAC key
```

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

## Web security

- Server-rendered pages, no third-party JavaScript, CSP
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; …`.
- `__Host-catherium` cookie (Secure, HttpOnly, SameSite=Strict), session
  IDs stored hashed, idle and absolute timeouts.
- Every POST needs a per-session CSRF token and a same-origin
  `Sec-Fetch-Site`/`Origin`.
- Login: constant-time comparisons, dummy hash for unknown users, lockout
  per account and rate limiting per address.
- Step-up authentication for sensitive actions.

## Database

| Table | Content |
|---|---|
| `meta` | setup state, wrapped keys, SSH identity (encrypted), settings, TLS (key encrypted) |
| `keyslots` | wrapped master key per unlock method |
| `users` | Argon2id hashes, encrypted TOTP secret, recovery code hashes, lockout state |
| `systems` | address, auth method, encrypted secret, pinned host key, facts (JSON) |
| `metrics` | one row per system and sample time (WITHOUT ROWID) |
| `audit` | actor, action, target, result, HMAC chain |
