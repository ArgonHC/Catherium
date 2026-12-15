# Changelog

All notable changes are listed here. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0 minor versions may
change behaviour.

## v0.5.0 — 2026-12-15

File browser, passkeys, REST API, backups and ACME.

### Added
- File browser on every SSH system (SFTP): browse, download files and
  folders (as `.tar.gz`), upload (streamed, up to `[files] max_upload_mb`,
  default 10 GiB), edit text files up to `max_edit_kb` (written atomically,
  mode kept), create folders, rename and delete. Editing and deleting need
  a fresh confirmation; every change is audited. Targets need the SFTP
  subsystem (`openssh-sftp-server` on Debian/Ubuntu).
- Temporary directory setting (*Settings › Temporary directory*) for
  upload buffering and the new "Buffer on Catherium" option of relay
  transfers, e.g. `/mnt/tmp` on a large disk. Catherium checks that the
  directory is writable, watches free space while it writes and shows the
  systemd drop-in needed for paths outside its sandbox.
- Passkeys (WebAuthn): add passkeys under *Account*, sign in with a passkey
  instead of password and TOTP, confirm sensitive actions with a passkey.
  Ed25519, ECDSA P-256 and RSA keys, user verification required, signature
  counter checked. No new dependency (own minimal CBOR/COSE parser, fuzzed).
- REST API `/api/v1` with personal access tokens (scopes `read`, `run`,
  `run-all`; expiry; shown once, stored as SHA-256): status, systems with
  metrics and updates, alerts, jobs, start a saved job, run results. Rate
  limited; failed authentications are throttled per address. See
  [docs/API.md](docs/API.md).
- Scheduled database backups (daily, configurable hour, keep N, directory),
  "Back up now", download with step-up confirmation, alert
  `catherium.backup` when a backup fails.
- ACME client for Catherium's own certificate (Let's Encrypt or an internal
  CA such as Iridium or step-ca): http-01 or tls-alpn-01, external account
  binding, extra trusted root certificates, automatic renewal when a third
  of the lifetime is left, alert `catherium.acme` on failures. A failed
  renewal never replaces the working certificate.

### Changed
- Resetting a user also removes their passkeys and API tokens.
- The CSRF token is compared in constant time.
- Database schema 5 (passkeys, API tokens); `catherium migrate` runs
  automatically during updates.

## v0.4.0 — 2026-12-14

Updates, jobs and file transfers.

### Added
- Update management for apt, dnf/yum, zypper and apk: Catherium checks
  every system for package updates (every 6 hours, or on demand), marks
  security updates and "reboot required", and installs all or only
  security updates on one or all systems with live output. Root access is
  limited to `/usr/local/sbin/catherium-pkg`, a root-owned helper with five
  fixed actions, through one sudo rule that the Updates page generates as a
  copy-and-paste command (checked with `visudo` before it is activated).
- Jobs: run a shell command, install updates, reboot, or transfer files on
  systems selected by name, tag or "all", on demand, once without saving,
  or on a cron schedule (five fields, names, steps, `@daily` and friends).
  Per-system time limit, parallelism, live output, cancel, a history of
  runs with output and exit codes (90 days), audit entries for every
  change and run. Saving and running commands, transfers and reboots needs
  a fresh password and TOTP confirmation.
- File transfers between systems: relayed through Catherium (`tar` over
  both SSH connections, no connectivity between the systems needed) or
  directly with rsync, using a one-time Ed25519 key that is limited to the
  source's addresses, has an expiry time and is removed after the run;
  the source pins the destination's confirmed host key. Optional
  `--delete`.
- Alert events `updates.security`, `updates.available`, `updates.reboot`
  and `job.failed`.
- Package update summary on each system page, "Run command" button.
- `[jobs]` configuration: `workers`, `update_check`, `retain`,
  `max_output`.
- New guide [docs/UPDATES.md](docs/UPDATES.md).

## v0.3.0 — 2026-12-14

Logs, terminal and network tools.

### Added
- Syslog receiver (`[syslog]`): UDP and TCP on port 514, optional TLS
  (RFC 5425) with Catherium's certificate; RFC 5424 and RFC 3164 messages,
  octet-counted and newline framing. Senders are matched to systems by
  their configured address and inventory addresses; other senders must be
  listed in `allow` (or `accept_unknown = true`). Per-sender rate limit,
  batched writes, retention (30 days by default).
- Syslog page with filters (system, severity, text), paging and a live
  view; the latest messages on each system page; setup instructions for
  rsyslog, QNAP QuLog Center, Proxmox VE and OpenWrt.
- Alert event `system.syslog` for messages with severity crit or worse.
- Web SSH terminal (xterm.js 6) over a WebSocket: as the system's user with
  the stored credentials, or as another user with a password that is used
  once. Step-up authentication, single-use tickets bound to the web
  session, same-origin check, 4 terminals per user, 15 minutes idle and 8
  hours maximum, audit entries for opening and closing.
- Network tools: ping, traceroute/tracepath, DNS (getent, dig/nslookup)
  and TCP port checks on a managed system; DNS, TCP port and TLS
  certificate checks on Catherium. Every run is audited.

### Changed
- The systemd unit grants `CAP_NET_BIND_SERVICE` (and nothing else) for
  the syslog port 514.

### Fixed
- Proxmox LXC and other containers were polled only sometimes: commands in
  the inventory script (`timedatectl`, `resolvectl`, `hostname -f`, `df`,
  …) could block on D-Bus, DNS or network mounts until the command timeout,
  and a failed inventory stopped the metrics poll and was retried in every
  round. Blocking commands are now limited to 3 s, metrics are collected
  first, and a failed inventory is retried every 10 minutes.

## v0.2.0 — 2026-12-14

Monitoring, SNMP and alerts.

### Added
- Metric history with automatic aggregation: raw samples (48 h), 5-minute
  rollups (30 days) and hourly rollups (400 days) with average and maximum;
  new `[collect]` settings `history_5m`, `history_1h` and `snmp_timeout`.
- Graphs with time ranges from 1 hour to 1 year, legend with last, average
  and maximum, crosshair tooltip; graphs per network interface and VLAN,
  per disk (read/write/busy), volume usage, temperatures and fans.
- Disk I/O collected from `/proc/diskstats` (whole disks and md devices).
- SNMP v2c and v3 (SHA, SHA-256, SHA-512 / AES, AES-256, DES for old firmware) polling: system
  group, IF-MIB with 64-bit counters, HOST-RESOURCES, UCD load and
  lm-sensors, and the QNAP NAS-MIB (disks, SMART, RAID, pools, volumes,
  fans, power supplies, temperatures). SNMP-only systems are supported.
- Alert evaluation after every poll and once a minute with thresholds that
  can be changed in the web UI; alerts open, escalate and resolve
  automatically and can be acknowledged.
- Notification center: e-mail, webhook (JSON, Slack, Discord; optional
  HMAC-SHA256 signature), ntfy and Gotify targets; rules by event family,
  severity and system or tag; resolve messages, reminders, test messages
  and a delivery log.
- Open alerts in the navigation and on the system page.

### Changed
- SNMP credentials and notification target secrets are encrypted with the
  app key: SNMP monitoring and notifications work while Catherium is
  sealed. SSH secrets stay under the master key.
- Hidden form sections are now really hidden (missing `[hidden]` rule).

## v0.1.0 — 2026-12-10

First release: the foundation.

### Added
- Web UI over HTTPS with a self-signed bootstrap certificate and upload of
  a certificate from your own CA (validated, hot-reloaded).
- Login with password and TOTP, recovery codes, lockout, step-up
  re-authentication, session management; several users with equal rights.
- Sealed keystore: master key in memory only, unlocked with a passphrase,
  the recovery key or an optional systemd credential (TPM2).
- Systems over SSH: Catherium's own Ed25519 key with a copy-and-paste
  setup command for a dedicated unprivileged user, or a private key or
  password; host key pinning with explicit trust and change detection.
- Dashboard with live status, CPU, memory, disk and network indicators.
- System details: OS, hardware, virtualisation, QNAP detection, interfaces
  with VLANs, addresses, reverse DNS, DNS and NTP servers, time offset,
  file systems, CPU/memory/load/network graphs.
- Tamper-evident audit log with an HMAC chain.
- Notice when a new Catherium release is available on GitHub.
- CLI: setup, doctor, migrate, backup, user management, auto-unseal
  credential, app key recovery, audit verification.
- Installer, updater with backup and rollback, uninstaller, hardened
  systemd unit, signed releases with SBOM and build provenance.
