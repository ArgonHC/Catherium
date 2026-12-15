# Hardening Catherium and its host

Catherium holds an SSH key that can log in to every managed system. In 0.1
that key reaches only an unprivileged user, but it still reveals a lot
about your network, and later versions (updates, jobs, file transfer) will
give it more power. Treat the Catherium host like a jump host.

---

## 1. Checklist

| | Recommendation |
|---|---|
| ☐ | Dedicated VM or LXC container for Catherium, nothing else on it |
| ☐ | Web UI (8443/tcp) reachable only from your admin network or VPN |
| ☐ | SSH to the Catherium host with keys only, no root login |
| ☐ | Automatic security updates on the host |
| ☐ | Clock synchronised (TOTP and time offsets depend on it) |
| ☐ | HTTPS certificate from your own CA instead of the self-signed one |
| ☐ | *Allowed source addresses* set, so Catherium's key works only from its address |
| ☐ | Every user has TOTP and stored recovery codes (enforced) |
| ☐ | Recovery key and unseal passphrase stored offline, not on the host |
| ☐ | Auto-unseal only with TPM2, or not at all |
| ☐ | Database backups copied off the host |
| ☐ | Host keys of managed systems compared on the console before trusting |

---

## 2. Network

- **Firewall**: allow 8443/tcp only from admin networks. With nftables:

  ```
  tcp dport 8443 ip saddr 192.168.10.0/24 accept
  tcp dport 8443 drop
  ```

  firewalld: `firewall-cmd --permanent --zone=internal --add-source=192.168.10.0/24 --add-port=8443/tcp`.
- **Do not expose Catherium to the internet.** Use a VPN (WireGuard,
  Tailscale) for remote access.
- **Reverse proxy** (optional): set `base_url` to the proxy's URL and list
  the proxy in `trusted_proxies` so lockouts and the audit log see the real
  client address. The proxy must pass `Origin`, `Sec-Fetch-Site` and
  `Host` unchanged and must not cache responses.

## 3. Managed systems

- Prefer the dedicated `catherium` user with Catherium's key over
  administrator accounts or passwords.
- Set *Settings › Allowed source addresses* to Catherium's IP once it is
  fixed, then re-run the setup command on each system: the key gets
  `from="…"` and is useless elsewhere.
- In `sshd_config` of the targets you can additionally restrict the user:

  ```
  Match User catherium
      AllowTcpForwarding no
      X11Forwarding no
      PermitTunnel no
  ```

  If you use `AllowUsers`/`AllowGroups`, add `catherium`.
- Never trust a changed host key without checking why it changed.

## 4. The service

The systemd unit already applies:

- an unprivileged user `catherium`, no capabilities (unless you choose a
  port below 1024), `NoNewPrivileges`;
- read-only system (`ProtectSystem=strict`), no access to `/home`,
  private `/tmp` and `/dev`, kernel and cgroup protection;
- `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`, only
  `AF_UNIX`/`AF_INET`/`AF_INET6` sockets;
- `LimitCORE=0`: no core dumps containing decrypted keys;
- the app key as an encrypted systemd credential.

Check the result with `systemd-analyze security catherium` (expected:
around 2.0, "OK").

## 5. Secrets and unsealing

| Layer | Protects | Against |
|---|---|---|
| Unseal passphrase (Argon2id) | master key → SSH key, system passwords | stolen disk or backup |
| App key (systemd credential, TPM2 if present) | TOTP secrets, TLS key, audit MAC, SNMP credentials, notification secrets (SMTP password, webhook secret, tokens) | database copied to another machine |
| Recovery key | emergency access | lost passphrase |

Without auto-unseal, a reboot leaves Catherium sealed until someone
unseals it — the most secure setting, at the price of a manual step. With
auto-unseal bound to TPM2 a stolen disk still cannot be unsealed on other
hardware; bound only to the host key, anyone with root or a copy of the
disk can.

SNMP credentials and notification secrets are under the app key, not the
master key, so that monitoring and alerts keep working while sealed. Keep
their reach small:

- Use **SNMP v3** with authentication and privacy (`authPriv`), a user
  that is only allowed to read, and allow UDP 161 only from Catherium.
  Avoid v2c on networks you do not control: the community travels in clear
  text.
- Give Catherium its own SMTP account or an app password that can only
  send, and use STARTTLS or TLS (Catherium refuses to log in without TLS).
- Use a long, random ntfy topic or an access token, and a signing secret
  for webhooks; check the `X-Catherium-Signature` header and the timestamp
  on the receiving side.
- Webhook redirects are not followed. Alert texts contain system names,
  mount points and error messages: send them only to services you trust.

### Updates, jobs and transfers

- Update management adds exactly one sudo rule per system: the service user
  may run `/usr/local/sbin/catherium-pkg` with one of five fixed arguments
  (check, upgrade, upgrade-security, reboot, version) as root. The script is
  root-owned and takes no package names. Enable it only on systems that
  Catherium should update; remove `/etc/sudoers.d/catherium` to revoke it.
  Anyone who controls Catherium (or its unsealed keys) can install pending
  updates and reboot those systems, nothing more.
- Command jobs run arbitrary shell code as the Catherium user on every
  target. Saving and running them needs a password and TOTP confirmation
  from the last 5 minutes, and every save and run is audited with the full
  command (first 1000 characters). Scheduled jobs run without a user
  present: review them under **Jobs** like cron jobs.
- Direct (rsync) transfers authorize a one-time key on the destination,
  limited to the source's addresses, without forwarding (`restrict`) and
  with an `expiry-time`, and remove it after the run. The source pins the
  destination's confirmed host key. The relay mode needs no access between
  the systems at all; prefer it if your systems should not talk to each
  other.
- Transfers and commands run with the Catherium user's rights on each
  system. Do not add the user to privileged groups (`docker`, `disk`,
  `wheel`, `sudo`) unless you accept that Catherium can use them.

### Files, API, passkeys, backups and ACME

- The file browser works with the `catherium` user's rights on each system
  (SFTP). Downloads, uploads, edits, renames and deletions are audited;
  editing and deleting need a fresh confirmation. Uploads are written to a
  temporary file on the Catherium server (mode 0600, removed afterwards,
  leftovers after a day) and then atomically renamed on the target.
- API tokens act with the rights of the user who created them, within
  their scope: `read` sees everything Catherium shows, `run` starts saved
  update jobs, `run-all` also starts saved command, transfer and reboot jobs.
  Use `read` where possible, set an expiry, keep one token per client and
  revoke unused ones (*Account › API tokens* shows the last use and
  address). Tokens are stored as SHA-256 hashes; creating one needs a fresh
  confirmation. The API ignores cookies, so CSRF does not apply; it is rate
  limited and failed authentications are throttled per address.
- Passkeys replace password and TOTP and require user verification on the
  device (PIN or biometrics). They are bound to the host name of
  `base_url`. A signature counter going backwards (cloned authenticator)
  blocks the login. Resetting a user removes their passkeys and tokens.
- Backups contain everything in the database; secrets in it stay encrypted
  with the master key or the app key. Keep the app key and the recovery key
  separate from the backups. Downloading a backup needs a fresh
  confirmation and is audited.
- ACME: the account key and an EAB HMAC key are stored encrypted with the
  app key. With http-01, Catherium briefly listens on port 80 and answers
  only the challenge path.

### Syslog, terminal and network tools

- The syslog receiver accepts only managed systems and the networks in
  `[syslog] allow`. Syslog over UDP and TCP is not authenticated: a device
  that can forge the address of a managed system can inject messages.
  Allow 514 only from your server networks; use TLS (`tls = ":6514"`)
  across untrusted networks. Set `enabled = false` if you do not use it.
- The web terminal needs a password and TOTP confirmation within the last
  5 minutes. As the `catherium` user it has no administrator rights; when
  you log in as another user, the password goes from the browser over
  HTTPS to Catherium and on to the system over SSH, and is not stored.
  Host key pinning applies as for monitoring. Opening and closing a
  terminal is audited; the typed commands are not.
- The terminal page relaxes the Content Security Policy for styles
  (`style-src 'unsafe-inline'`) because xterm.js creates style elements.
  Scripts remain restricted to Catherium's own files.
- Network tools accept only host names and IP addresses (no options, no
  shell syntax) and are audited. They let any Catherium user test which
  hosts and ports are reachable from Catherium and from managed systems.

## 6. Sessions and login

- Sessions expire after 30 minutes of inactivity and after 12 hours in any
  case (`[session]`). Sign out on shared computers.
- 8 wrong passwords or codes lock an account for 15 minutes; the login
  form is additionally rate-limited per client address.
- *Account › Active sessions* lists and ends your sessions.
- Review the *Audit log* occasionally; *Verify chain* detects edits of the
  database.

## 7. Updates

Install Catherium updates promptly (`update.sh` verifies their Ed25519
signature). Watch the repository's releases or rely on the note in the web
UI. Security fixes are only made for the latest release before 1.0.
