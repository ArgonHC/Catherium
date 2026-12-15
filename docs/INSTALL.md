# Installing Catherium

This guide takes you from a fresh Linux server to a working Catherium:
installation, the setup wizard, first login, your own HTTPS certificate,
adding the first systems, updates, backups and troubleshooting.

Plan about 20 minutes for the first installation.

---

## Contents

1. [Before you start](#1-before-you-start)
2. [Install Catherium](#2-install-catherium)
3. [Run the setup wizard](#3-run-the-setup-wizard)
4. [First login and unsealing](#4-first-login-and-unsealing)
5. [HTTPS certificate](#5-https-certificate)
6. [Add your first system](#6-add-your-first-system)
7. [Users](#7-users)
8. [Automatic unseal (optional)](#8-automatic-unseal-optional)
9. [Updating](#9-updating)
10. [Backup and restore](#10-backup-and-restore)
11. [Troubleshooting](#11-troubleshooting)
12. [Reference: files, ports, commands](#12-reference)
13. [Uninstalling](#13-uninstalling)

---

## 1. Before you start

### System requirements

| | Minimum | Recommended | Notes |
|---|---|---|---|
| CPU | 1 core, amd64 or arm64 | 2 cores | polling 50 systems every 30 s is light work |
| RAM | 256 MB | 512 MB | Catherium itself uses about 30–80 MB |
| Disk | 1 GB free | 5 GB | metrics of 50 systems for 48 h take a few MB |
| systemd | 247 | 250 or newer | 250+ encrypts the app key with `systemd-creds` and enables auto-unseal |
| OpenSSL | 3.0 | | only for verifying release signatures during install and update |
| Clock | synchronised (NTP) | | TOTP and the time offsets of your systems depend on it |
| Network | SSH (TCP 22) to every managed system | a DNS name for Catherium | |

Runs on physical servers, VMs and LXC containers (Proxmox: enable
*nesting* for the full systemd sandbox; without it the installer relaxes
the sandbox and tells you so).

### Supported operating systems for the Catherium server

| Distribution | Versions | Notes |
|---|---|---|
| Debian | 12, 13 | reference platform |
| Ubuntu Server LTS | 22.04, 24.04 | 22.04 has systemd 249: app key as root-only file, no auto-unseal |
| RHEL, Rocky Linux, AlmaLinux, CentOS Stream | 9, 10 | SELinux enforcing is supported (the installer labels the binary) |
| openSUSE Leap, SLES | 15 SP6 and newer | the installer adds `openssl-3` for signature checks |

The **managed systems** are a different matter: anything with an SSH
server and a POSIX shell works — see [SYSTEMS.md](SYSTEMS.md).

Check a machine before installing:

```bash
curl -fLO https://raw.githubusercontent.com/ArgonHC/Catherium/main/scripts/install.sh
bash install.sh --check-only
```

### Your secrets

The setup wizard asks for two secrets and shows you a third. Prepare a
password manager entry for each:

| Secret | Used for | If lost |
|---|---|---|
| Password of the first user (12+ characters) | Signing in (plus TOTP) | `sudo catherium user reset NAME` |
| Unseal passphrase (16+ characters) | Decrypting the stored SSH key and passwords after every restart | Unseal with the recovery key, then set a new passphrase under *Settings* |
| **Recovery key** (shown once) | Unsealing and restoring a lost app key when the passphrase is lost | Together with a lost passphrase: the stored SSH key and passwords are lost; you have to set up the systems again |

---

## 2. Install Catherium

```bash
curl -fLO https://raw.githubusercontent.com/ArgonHC/Catherium/main/scripts/install.sh
less install.sh
sudo bash install.sh --host catherium.example.internal
```

The installer

1. checks the platform (distribution, architecture, systemd),
2. downloads the latest release, verifies `SHA256SUMS.sig` with the
   Ed25519 key built into the script and the archive checksum,
3. creates the system user `catherium` and the directories
   `/opt/catherium`, `/etc/catherium` (0750), `/etc/catherium/credentials`
   (0700, root), `/var/lib/catherium` and `/var/backups/catherium` (0700),
4. writes `/etc/catherium/catherium.toml` from the example (never
   overwritten on later runs),
5. installs the hardened unit `/etc/systemd/system/catherium.service`,
6. runs the setup wizard and starts the service,
7. offers to open the port in an active firewalld or ufw.

Options:

| Option | Meaning |
|---|---|
| `--host NAME` | DNS name in the web UI URL (default: `hostname -f`) |
| `--port PORT` | HTTPS port (default 8443; ports below 1024 get `CAP_NET_BIND_SERVICE` in a drop-in) |
| `--version vX.Y.Z` | install a specific release |
| `--binary ./catherium` | install a binary you built yourself (`make build`) |
| `--non-interactive` | skip the wizard (run `sudo catherium setup` later) |
| `--no-start`, `--open-firewall`, `--force` | see `install.sh --help` |

From an extracted release archive run `sudo ./install.sh` in the archive
directory; it uses the binary next to it and downloads nothing.

---

## 3. Run the setup wizard

The installer starts it for you; otherwise run `sudo catherium setup`.

1. **First username** (default `admin`) and its **password**. The password
   must be changed at first login and TOTP must be enrolled.
2. **Unseal passphrase**. It derives (Argon2id, 128 MiB) the key that
   unlocks the master key.
3. The **recovery key** is shown once. Store it offline (password manager,
   printed copy in a safe) and press Enter.

For automation the secrets can come from the environment:

```bash
sudo CATHERIUM_ADMIN_PASSWORD='…' CATHERIUM_UNSEAL_PASSPHRASE='…' \
  catherium setup --admin owner --yes --recovery-key-file /root/catherium-recovery.txt
```

Then `sudo systemctl enable --now catherium`.

---

## 4. First login and unsealing

1. Open `https://catherium.example.internal:8443`. The browser warns about
   the self-signed certificate until you complete [section 5](#5-https-certificate);
   compare the fingerprint shown in the journal
   (`journalctl -u catherium | grep sha256_fingerprint`) if you want to be sure.
2. Sign in, set a new password, scan the QR code with Google Authenticator
   (or Aegis, 2FAS, 1Password, Bitwarden …) and enter a code.
3. Save the **ten recovery codes**. Each works once instead of a TOTP code.
4. Click **Unseal now** and enter the unseal passphrase. Until then
   Catherium cannot use its SSH key, so no system is polled.

After every restart of the service Catherium is sealed again, unless you
enable [automatic unseal](#8-automatic-unseal-optional). **Seal** under
*Settings* clears the keys from memory immediately.

---

## 5. HTTPS certificate

Under *Settings › HTTPS certificate* upload a certificate and its private
key (PEM, file or pasted text), optionally with the chain. Catherium checks
that

- the key matches the certificate,
- the certificate is currently valid and allows server authentication,
- it covers the host name of `base_url`,

and switches to it without a restart. The key is stored encrypted with the
app key.

With [Iridium](https://github.com/ArgonHC/iridium-ca): issue a *TLS server*
certificate for `catherium.example.internal` with server-side key
generation, download certificate, chain and key as PEM, upload them here.
Make sure the Iridium root is trusted by your browser. Renew before expiry
(Catherium shows the remaining days), or let Catherium do it with ACME:

### Automatic certificate (ACME)

Under *Settings › HTTPS certificate › Automatic certificate (ACME)* enter
the directory URL of your CA (Let's Encrypt:
`https://acme-v02.api.letsencrypt.org/directory`, or the ACME directory of
Iridium or step-ca), optionally a contact address, and choose the challenge:

- **http-01** (default): the CA connects to port 80 of the host name in
  `base_url`. Catherium listens on `:80` (configurable) only while the CA
  validates; the systemd unit already allows binding to low ports.
- **tls-alpn-01**: the CA connects to port 443. Works only if Catherium
  listens on 443 or a port forward maps 443 to Catherium's port.

For an internal CA whose root certificate this host does not trust, paste
the root (PEM). If the CA requires external account binding, enter the key
ID and the base64url HMAC key (stored encrypted). Catherium requests a
certificate right away, renews it when a third of its lifetime is left,
retries failures every six hours and raises the alert `catherium.acme`.
A failed renewal keeps the current certificate.

*Use a self-signed certificate again* generates a new bootstrap
certificate.

---

## 6. Add your first system

See [SYSTEMS.md](SYSTEMS.md) for details per platform. In short:

1. *Dashboard › Add system*: name, address, SSH port, user `catherium`,
   authentication *Catherium's key*.
2. The **Setup** page shows a command. Paste it into a shell on the target
   (as root or with sudo). It creates the user `catherium` without password
   and without sudo rights and installs Catherium's public key with
   `restrict,pty` and, if configured under *Settings*, `from="…"`.
   The command prints the host key fingerprints of the target.
3. Click **Fetch host key**, compare the fingerprint with the output of
   step 2 and click **Trust**.
4. Catherium collects facts (OS, interfaces, DNS, NTP, file systems) and
   then metrics every 30 seconds.

For a NAS or a switch you can additionally (or only) enable **SNMP** in
the system form; see [SYSTEMS.md](SYSTEMS.md#snmp-on-the-qnap).

### Alerts and notifications

Catherium raises alerts on its own (*Alerts* in the navigation), but sends
them nowhere until you set it up:

1. *Alerts › Targets*: add an **e-mail** target (SMTP server, STARTTLS or
   TLS, optional login, sender, recipients), a **webhook**, an **ntfy**
   topic or a **Gotify** server, then click **Send test**.
2. *Alerts › Rules*: add a rule, for example "all events from *warning*
   to my phone", or "hardware events of systems tagged `nas` to e-mail".
   Optionally also send a message when an alert is resolved and repeat
   messages every few hours while it is still firing.
3. *Alerts › Thresholds*: adjust when CPU, memory, disk, clock offset and
   temperature alerts fire.

Notifications are sent while Catherium is sealed as well, including the
alert that it is sealed (after 10 minutes).

### Syslog

Catherium receives syslog messages on 514/udp and 514/tcp (see `[syslog]`
in the configuration). Open these ports in Catherium's firewall for your
systems, for example with firewalld:

```bash
sudo firewall-cmd --permanent --add-port=514/udp --add-port=514/tcp && sudo firewall-cmd --reload
```

Then point the systems at Catherium. The *Syslog* page shows the exact
commands; for rsyslog it is

```bash
echo '*.info @@catherium.example.internal:514' | sudo tee /etc/rsyslog.d/90-catherium.conf
sudo systemctl restart rsyslog
```

Only managed systems (their configured address and the addresses of their
interfaces) may send. Add other senders, such as a switch, with
`allow = ["192.168.1.2"]`. For TLS set `tls = ":6514"`; the receiver then
uses Catherium's HTTPS certificate.

### Terminal and network tools

*Terminal* on a system page opens a shell in the browser, as the system's
user with the stored credentials or as another user with a password you
type in (not stored). *Network tools* runs ping, traceroute, DNS and port
checks on a managed system, and DNS, port and TLS checks on Catherium.

### Updates, jobs and transfers

*Updates* lists the available package updates of all systems. Catherium's
user has no root rights, so each system needs a one-time command that
installs a small root-owned helper and a narrow sudo rule (copy it from the
Updates page). *Jobs & transfers* runs commands, updates, reboots and file
copies on demand or on a cron schedule. Details:
[UPDATES.md](UPDATES.md).

### File browser

*Files* on a system page opens a file browser over SFTP (install
`openssh-sftp-server` on Debian/Ubuntu if the system reports that the SFTP
subsystem is missing). It works with the rights of the `catherium` user on
that system. Uploads are streamed to a temporary file on the Catherium
server first. By default that is the service's private `/tmp`; for large
files choose a directory on a bigger disk under *Settings › Temporary
directory*, e.g. `/mnt/tmp`. Because of the systemd sandbox the directory
must be allowed once:

```bash
sudo install -d -o catherium -g catherium -m 0700 /mnt/tmp
sudo mkdir -p /etc/systemd/system/catherium.service.d
printf '[Service]\nReadWritePaths=/mnt/tmp\n' | sudo tee /etc/systemd/system/catherium.service.d/tempdir.conf
sudo systemctl daemon-reload && sudo systemctl restart catherium
```

Paths under `/home` are not possible (`ProtectHome`). Limits are set in
`[files]` of the configuration (`max_upload_mb`, `max_edit_kb`).

### Passkeys and API tokens

Under *Account* you can add passkeys (sign in without password and code;
they work only at the host name of `base_url`) and create API tokens for
the [REST API](API.md).

---

## 7. Users

*Users* lists all accounts. All users have the same rights in 0.1.

- **Add user**: username and initial password; the user must change it and
  enrol TOTP at first login.
- **Reset**: new initial password, TOTP and recovery codes cleared.
- **Disable / Enable**, **Delete**. The last active user cannot be
  disabled or deleted.

Sensitive actions (managing users, changing the HTTPS certificate or the
passphrase, sealing, deleting systems, trusting a *changed* host key) ask for password and TOTP again if the last confirmation is older
than 5 minutes. Locked out? `sudo catherium user enable NAME` or
`sudo catherium user reset NAME`.

---

## 8. Automatic unseal (optional)

With systemd 250+ Catherium can unseal itself at boot with an encrypted
systemd credential:

```bash
sudo /opt/catherium/enable-auto-unseal.sh                    # bound to TPM2 + host key
sudo /opt/catherium/enable-auto-unseal.sh --allow-host-key   # no TPM2: bound to the host key only
sudo /opt/catherium/enable-auto-unseal.sh --disable
```

Trade-off: anyone who can boot this machine (or, with `--allow-host-key`,
read its disk) can then use the stored SSH key. Without auto-unseal a
stolen disk is useless without the passphrase.

---

## 9. Updating

The web UI shows a note when a newer release exists (*Settings › Updates*,
checked daily; disable with `[updates] check = false`).

```bash
sudo /opt/catherium/update.sh                    # latest release
sudo /opt/catherium/update.sh --version v0.2.0
sudo /opt/catherium/update.sh --rollback         # previous release
```

`update.sh` verifies the signature, stops the service, writes a backup of
the database to `/var/backups/catherium/`, installs the release next to the
old one, migrates the database, starts the service and checks `/healthz`.
If anything fails it restores the backup and the old release. The last
three releases are kept in `/opt/catherium/releases/`.

---

## 10. Backup and restore

Catherium backs up its database every day at 03:00 to
`/var/backups/catherium/catherium-auto-*.db` and keeps 14 copies. Change the
hour, the number and the directory under *Settings › Backups* (another
directory needs the same `ReadWritePaths` drop-in as the temporary
directory), start a backup with *Back up now* and download backups there.
Copy them off the host, for example with a transfer job.

What to back up:

| Item | Where | Notes |
|---|---|---|
| Database | `sudo catherium backup --output /root/catherium-$(date +%F).db` | consistent while the service runs; holds only encrypted secrets |
| Configuration | `/etc/catherium/catherium.toml` | |
| App key | `/etc/catherium/credentials/catherium-app-key*` | a `.cred` file only decrypts on this machine; the database contains a copy encrypted with the master key, see below |
| Recovery key, unseal passphrase | password manager | never next to the backup |

**Restore** on the same or a new machine: install Catherium with
`--non-interactive`, stop the service, copy the database to
`/var/lib/catherium/catherium.db` (owner `catherium`, mode 0600) and the
configuration to `/etc/catherium/`. If the app key file did not come along
(e.g. a `.cred` from another machine), recreate it:

```bash
sudo catherium recover-app-key        # asks for the unseal passphrase or the recovery key
sudo systemctl start catherium
```

---

## 11. Troubleshooting

| Symptom | Check |
|---|---|
| Service does not start, exit code 78 | not set up yet: `sudo catherium setup` |
| Anything else at start | `sudo catherium doctor`, `journalctl -u catherium -n 50` |
| `226/NAMESPACE` in an LXC container | enable nesting (`pct set <CTID> --features nesting=1`) or let the installer write the relaxed `lxc.conf` drop-in |
| "Request blocked" (403) after login | `base_url` does not match the URL in the browser (Origin check), or a reverse proxy strips headers |
| TOTP codes rejected | clock of the Catherium server or the phone is off (`timedatectl`) |
| System *host key changed* | the target was reinstalled or its address now points elsewhere; verify on the console, then trust the new key on the system page |
| System *permission denied* | setup command not run, or `from=` restriction does not include Catherium's address (*Settings › Source addresses*) |
| QNAP: login fails | see [SYSTEMS.md](SYSTEMS.md#qnap-qts--quts-hero) |
| No interfaces shown | the target has neither `ip` nor `ifconfig`; Catherium falls back to `/sys/class/net`, so addresses may be missing |

---

## 12. Reference

### Files

| Path | Content |
|---|---|
| `/opt/catherium/releases/vX.Y.Z/catherium` | binary; `/opt/catherium/current` points to the active release |
| `/usr/local/bin/catherium` | symlink for the CLI |
| `/etc/catherium/catherium.toml` | configuration ([example](../deploy/config/catherium.example.toml)) |
| `/etc/catherium/credentials/` | app key and optional unseal credential (root only) |
| `/var/lib/catherium/catherium.db` | SQLite database (WAL) |
| `/var/backups/catherium/` | daily and pre-update backups |

### Ports

| Port | Direction | Purpose |
|---|---|---|
| 8443/tcp | inbound | web UI (HTTPS) and REST API |
| 80/tcp | inbound | only during ACME http-01 validation |
| 22/tcp (or custom) | outbound | SSH to managed systems |
| 22/tcp (or custom) | between systems | only for direct (rsync) transfers: from the source to the destination |
| 161/udp | outbound | SNMP to systems with SNMP enabled |
| 514/udp, 514/tcp | inbound | syslog from managed systems (6514/tcp with TLS, optional) |
| 587, 465 or 25/tcp | outbound | SMTP for e-mail targets |
| 80/443/tcp | outbound | webhook, ntfy and Gotify targets |
| 443/tcp | outbound | `api.github.com` for the release check (optional) |

### Commands

```
catherium setup | migrate | doctor | version | is-setup
catherium backup --output FILE
catherium user list | add NAME | reset NAME | enable NAME
catherium keyslot add-credential [--with-key host+tpm2|tpm2|host]
catherium recover-app-key [--output FILE]
catherium audit verify
```

---

## 13. Uninstalling

```bash
sudo /opt/catherium/uninstall.sh            # keeps configuration, data and backups
sudo /opt/catherium/uninstall.sh --purge    # also deletes them (asks first)
```

First remove the `catherium` user from your managed systems with the
command shown on each system's *Setup* page.
