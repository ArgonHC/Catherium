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
| App key (systemd credential, TPM2 if present) | TOTP secrets, TLS key, audit MAC | database copied to another machine |
| Recovery key | emergency access | lost passphrase |

Without auto-unseal, a reboot leaves Catherium sealed until someone
unseals it — the most secure setting, at the price of a manual step. With
auto-unseal bound to TPM2 a stolen disk still cannot be unsealed on other
hardware; bound only to the host key, anyone with root or a copy of the
disk can.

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
