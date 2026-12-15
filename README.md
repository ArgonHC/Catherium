<p align="center">
  <img src="docs/assets/catherium-icon.svg" alt="Catherium" width="112" height="112">
</p>

<h1 align="center">Catherium</h1>

<p align="center">
  <strong>Self-hosted, agentless manager for the Linux systems in your homelab.</strong><br>
  Servers, VMs, containers and NAS systems over SSH — one static binary, secure by default.
</p>

<p align="center">
  <a href="docs/INSTALL.md">Installation</a> ·
  <a href="docs/SYSTEMS.md">Adding systems</a> ·
  <a href="docs/UPDATES.md">Updates &amp; jobs</a> ·
  <a href="docs/API.md">REST API</a> ·
  <a href="docs/HARDENING.md">Hardening</a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

Catherium shows all your Linux machines on one dashboard: whether they are
reachable, how loaded they are, which OS they run, how their network, DNS
and time are configured and how full their disks are. It needs **no agent**
on the managed systems: it logs in over SSH as a dedicated, unprivileged
user and runs short, read-only POSIX shell commands, and it reads NAS
hardware (disks, RAID, fans, temperatures) over SNMP.

It runs as a single Go binary with a hardened systemd unit on Debian,
Ubuntu, Red Hat Enterprise Linux, Rocky Linux, AlmaLinux, CentOS Stream,
openSUSE Leap and SLES — no Docker, no database server, no runtime.

> **Status:** 0.5. Login with TOTP or passkeys, TLS with ACME, the system
> inventory, long-term graphs, SNMP, alerts with notifications, a syslog
> server, a web SSH terminal, network tools, package updates, scheduled jobs,
> file transfers, a file browser, a REST API and scheduled backups work; 1.0
> brings an external review (see the [roadmap](#roadmap)).
> Not independently audited yet. Read [SECURITY.md](SECURITY.md) before relying on it.

## Features

**New in 0.5: files, passkeys, API, backups, ACME**
- **File browser** over SFTP: browse, upload (streamed, buffered in a
  configurable temporary directory such as `/mnt/tmp`), download files and
  folders, edit text files, rename, delete.
- **Passkeys** (WebAuthn) for sign-in and step-up confirmation.
- **REST API** with scoped, expiring personal tokens, e.g. for Home
  Assistant: [docs/API.md](docs/API.md).
- **Scheduled backups** of the database with retention and download.
- **ACME client**: Catherium requests and renews its own certificate from
  Let's Encrypt or an internal CA (Iridium, step-ca).

**0.4: updates, jobs, file transfers**
- **Update manager** for apt, dnf/yum, zypper and apk: available and
  security updates of all systems at a glance, "reboot required", install
  on one or all systems with live output. Root rights are limited to one
  root-owned helper with five fixed actions through one sudo rule,
  generated as a copy-and-paste command.
- **Jobs**: commands, updates, reboots and transfers on systems or tags,
  on demand or on a cron schedule, with a run history, output and exit
  codes per system, cancel, and an alert when a job fails.
- **File transfers** between systems, relayed through Catherium (`tar`
  streams, no connection between the systems needed) or directly with
  rsync using a one-time key that only the source can use, expires and is
  removed after the run. Guide: [docs/UPDATES.md](docs/UPDATES.md).

**0.3: logs, terminal, network tools**
- **Syslog server** on 514/udp and 514/tcp (optional TLS on 6514, RFC 5425)
  for RFC 5424 and BSD syslog. Only managed systems and configured networks
  may send; rate limited per sender. Search by system, severity and text,
  live view, the latest messages on each system page, an alert for
  critical messages, copy-and-paste setup for rsyslog, QNAP and OpenWrt.
- **Web SSH terminal** (xterm.js) with Catherium's stored credentials or a
  one-time password for another user. Opening needs a fresh password and
  TOTP confirmation; sessions end after 15 minutes idle, 8 hours or
  sign-out, and are recorded in the audit log.
- **Network tools**: ping, traceroute, DNS and TCP port checks run on any
  managed system; DNS, port and TLS certificate checks run on Catherium.
- Proxmox LXC containers are polled reliably (blocking commands in
  containers are time-limited).

**0.2: monitoring and alerts**
- **Long-term history**: raw samples for 48 hours, 5-minute averages and
  maxima for 30 days, hourly values for 400 days (all configurable).
  Graphs for 1 hour to 1 year with a crosshair tooltip.
- Graphs **per network interface and VLAN**, **disk I/O** per disk and in
  total, volume usage, temperatures and fans.
- **SNMP v2c and v3** (SHA-2 authentication, AES encryption). QNAP NAS
  (tested model: TS-932PX) show disks with SMART state and temperature,
  RAID groups, storage pools, volumes, fans, power supplies and system
  temperature. Other devices show the standard MIBs (interfaces, storage,
  CPU, lm-sensors). Systems can be SNMP-only (switches, NAS without SSH).
- **Alerts**: unreachable systems, changed host keys, CPU, memory, file
  systems and volumes, clock offset, disk/RAID/pool/volume/fan/PSU
  failures, temperatures, Catherium sealed, certificate expiry, new
  release. Thresholds are editable in the web UI.
- **Notification center**: targets for **e-mail** (STARTTLS/TLS),
  **webhooks** (JSON, Slack, Discord, optional HMAC signature), **ntfy**
  and **Gotify**; rules by event, severity and system or tag, with
  "resolved" messages, reminders and acknowledgement; test button and
  delivery log.
- SNMP credentials and notification secrets are encrypted with the app key,
  so SNMP monitoring and alerts keep running while Catherium is sealed.


**Dashboard**
- One table of all systems with status, OS, uptime and small live CPU,
  memory, disk and network indicators (Server-Sent Events, no page reloads).
- Filter by name, address or tag; unreachable systems and changed host keys
  stand out.

**System details**
- Name, OS, kernel, architecture, hardware model, virtualisation
  (KVM, Proxmox LXC, Docker, …) and QNAP detection.
- IP addresses per interface with **VLAN** and parent interface, MAC, MTU
  and link state; DNS names, **reverse DNS** of every address, configured
  **DNS servers** and search domains, configured **NTP servers**.
- **System time** and its offset from Catherium (corrected for the round
  trip), highlighted when it drifts.
- CPU, memory, load and network graphs (48 hours by default), per-file
  system usage.

**Managing systems**
- Agentless over SSH with a dedicated `catherium` user. The web UI shows a
  **copy-and-paste command** that creates the user, installs Catherium's
  key with `restrict` (no forwarding) and optionally `from=` and prints the
  host key fingerprints to compare.
- Alternatively your own SSH key or a password (stored encrypted).
- **Host key pinning**: unknown keys must be trusted explicitly; a changed
  key blocks the connection until you review it.
- Works with BusyBox systems (QNAP QTS, Alpine) as well as full
  distributions; up to about 50 systems with the default settings.

**Security**
- Login with **password + TOTP** (Google Authenticator and compatible),
  one-time recovery codes, lockout after repeated failures, step-up
  re-authentication for sensitive actions.
- All stored secrets (SSH private key, passwords of systems, TOTP secrets,
  TLS key) are encrypted; the master key exists **only in memory** after
  unseal with a passphrase, the recovery key or an optional TPM2-bound
  systemd credential.
- **HTTPS only**: self-signed bootstrap certificate, upload of a
  certificate from your own CA (e.g. [Iridium](https://github.com/ArgonHC/iridium-ca)),
  hot reload without restart.
- Strict CSP without inline code, CSRF tokens plus origin checks,
  `__Host-` session cookie, HSTS.
- Tamper-evident **audit log** (HMAC hash chain).
- Unprivileged service user, hardened systemd unit, releases signed with
  Ed25519 and verified by the installer.
- Notice in the web UI when a **new release** is available on GitHub.

## Quick start

With a DNS name for the server (here `catherium.example.internal`):

```bash
curl -fLO https://raw.githubusercontent.com/ArgonHC/Catherium/main/scripts/install.sh
less install.sh                                   # read it first
sudo bash install.sh --host catherium.example.internal
```

The installer detects the distribution, downloads the latest release,
verifies its Ed25519 signature, creates the service user and directories,
writes `/etc/catherium/catherium.toml`, runs the setup wizard (first user,
unseal passphrase, recovery key) and starts the service. Open
`https://<host>:8443`, sign in, enrol TOTP, unseal — then add your first
system. Details: [docs/INSTALL.md](docs/INSTALL.md).

## Roadmap

| Version | Content |
|---|---|
| 0.1 | Foundation: login with TOTP, systems over SSH, dashboard, detail view, TLS, audit, installer |
| 0.2 | Monitoring: longer metric history, per-NIC/VLAN graphs, disk IO, SNMP (QNAP TS-932PX first), alerts, notification center (e-mail, webhooks, ntfy, Gotify) with rules |
| 0.3 | Syslog server, web SSH terminal, debugging tools (ping, traceroute, DNS, port, TLS) |
| 0.4 | Update manager (apt, dnf, zypper, apk) with a narrow sudoers allowlist, job manager (one-off and scheduled), file transfer between systems (relay or direct rsync) |
| **0.5** | File browser, passkeys (WebAuthn), REST API, backups, ACME client |
| 1.0 | External security review |

## Building from source

Go 1.26.12 or newer:

```bash
make build        # ./catherium
make test         # tests with the race detector
make release      # signed release archives are built by GitHub Actions
```

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
