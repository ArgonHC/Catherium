# Adding systems

Catherium manages systems **agentless**: it connects over SSH and runs
short POSIX shell commands (`cat /proc/…`, `df`, `ip`, `date`, …). Nothing
is installed on the target, nothing listens on it.

## What a target needs

- An SSH server reachable from Catherium.
- A POSIX shell (`/bin/sh`: dash, bash, BusyBox ash all work).
- Linux `/proc` and `/sys`. Optional tools improve the details: `ip` (or
  `ifconfig`), `df`, `resolvectl`, `chronyc`/`timedatectl`, `getent`.
- For update management: `sudo` and apt, dnf/yum, zypper or apk, plus the
  one-time enable command from the Updates page ([UPDATES.md](UPDATES.md)).
  For transfers: `tar` (relay) or `rsync` (direct).

Tested in 0.1: Debian, Ubuntu, Proxmox VE (host and LXC), RHEL family,
Alpine and BusyBox-based systems. QNAP QTS/QuTS hero see
[below](#qnap-qts--quts-hero).

## Authentication methods

| Method | When | Stored |
|---|---|---|
| **Catherium's key** (recommended) | normal case: the dedicated user `catherium` with Catherium's Ed25519 key | nothing per system; the private key is encrypted with the master key |
| Private key | you want to use an existing key pair | the PEM key, encrypted with the master key |
| Password | appliances where you cannot add a key | the password, encrypted with the master key |

Secrets are only decrypted in memory while Catherium is unsealed.

## The setup command

The *Setup* page of each system shows a command like this (shortened):

```sh
sudo sh -eu <<'CATHERIUM_SETUP'
U=catherium
KEY='restrict,pty ssh-ed25519 AAAA… catherium'
# create the user (useradd or BusyBox adduser), no password ('*'),
# write ~catherium/.ssh/authorized_keys (0600), restore SELinux labels,
# print the host key fingerprints
CATHERIUM_SETUP
```

What it does and does not do:

- The user `catherium` gets **no password** (`*`, so password logins are
  impossible but key logins work even on systems without PAM) and **no
  sudo rights**. Everything Catherium reads in 0.1 is readable by
  unprivileged users.
- `restrict` disables port, agent and X11 forwarding for the key; `pty`
  re-allows a terminal for the web terminal.
- If you set *Settings › Allowed source addresses*, the key also gets
  `from="…"`, so it only works from Catherium's address.
- It is idempotent: running it again replaces the key.
- Update management is a separate, optional command on the *Updates* page:
  it installs a root-owned helper and a sudo rule for exactly its five
  actions, so you decide per system ([UPDATES.md](UPDATES.md)).

To remove access, run the removal command at the bottom of the *Setup*
page (`userdel -r catherium`).

## Host keys

Catherium never connects to a host whose key you have not trusted:

1. *Fetch host key* reads the key offered by the target (status *pending*).
2. Compare its SHA256 fingerprint with the output of the setup command or
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the console.
3. *Trust* pins the key **and its algorithm**.

If the key changes later (reinstall, IP reused by another machine, or an
attack), Catherium stops polling the system, shows *host key changed* and
asks you to confirm the new fingerprint with password and TOTP. Changing
the address or port of a system also resets the trust.

## Containers and VMs

- **Proxmox LXC / LXD / Incus containers**: add them like any host
  (SSH inside the container). Load and memory reflect the container's
  cgroup view where `/proc` is virtualised (LXCFS).
  In unprivileged containers `timedatectl` and `resolvectl` often wait
  for a D-Bus service that cannot start, and `hostname -f` or `df` can
  hang on a broken resolver or a dead network mount. Catherium limits
  each of these commands to 3 seconds and collects metrics even when the
  inventory fails (it retries the inventory every 10 minutes and logs
  the reason).
- **Docker containers** usually have no SSH server; monitor the Docker
  host instead. Virtual bridges and `veth`/`docker*` interfaces are left
  out of the network totals so container traffic is not counted twice.
- **VMs** are detected (KVM, VMware, Hyper-V, Xen, …) from
  `systemd-detect-virt` or DMI data.

## QNAP QTS / QuTS hero

The QNAP TS-932PX is the reference NAS. QTS differs from a normal
distribution in two ways:

1. `/etc` lives on a RAM disk: users created with `adduser` in a shell
   **disappear after a reboot**. Create the user in the QTS web interface
   instead (*Control Panel › Users › Create*, name `catherium`, a long
   random password you do not need to keep, no shared folder rights).
2. QTS allows SSH only for administrators by default. Since QTS 5.0 you
   can allow other users under *Control Panel › Network & File Services ›
   Telnet/SSH › Edit Access Permission*
   ([QNAP documentation](https://docs.qnap.com/operating-system/qts/5.0.x/en-us/editing-ssh-access-permissions-9E9CFBD6.html)).

Then add the key: sign in once by SSH as an administrator and run

```sh
H=/share/homes/catherium            # requires "Enable home folder for all users"
mkdir -p "$H/.ssh" && chmod 700 "$H/.ssh"
echo 'restrict,pty ssh-ed25519 AAAA… catherium' > "$H/.ssh/authorized_keys"   # line from the Setup page
chmod 600 "$H/.ssh/authorized_keys" && chown -R catherium "$H/.ssh"
```

If this is not possible on your model or firmware, use the authentication
method *Password* with the `catherium` user, or *Private key* with an
administrator account (less ideal: that account can change the NAS).

Catherium detects QTS (`getcfg`) and shows the model and firmware.
Volumes, RAID state, disk health and temperatures, fans and power supplies
come from **SNMP**, because QTS exposes them reliably only there.

Package updates are not managed on QTS (firmware and App Center update it);
the Updates page shows the NAS as "not supported". Transfers to and from
the NAS work in both modes as far as the user's share permissions allow
(rsync is part of QTS). For the direct mode with the NAS as destination,
the temporary key goes into the user's `authorized_keys` like the main key.

### SNMP on the QNAP

1. In QTS open *Control Panel › Network & File Services › SNMP* and enable
   the SNMP service (UDP port 161).
2. Choose **SNMP V3** (recommended): enter a user name, authentication
   **HMAC-SHA** (not MD5) with a password of 8+ characters, and enable
   privacy with a second password. On firmware that offers only SNMP V1/V2,
   set a long, random community instead of `public`.
3. Allow UDP 161 from the Catherium host only, if the QTS firewall
   (QuFirewall) is in use.
4. In Catherium edit the system (or add it): *SNMP monitoring* → *SNMP v3*,
   user, *SHA* and the two passwords. As encryption choose *AES*; if the
   NAS does not answer, its firmware probably encrypts with DES only:
   choose *DES (legacy)* then. For a
   NAS that you do not want to log in to by SSH at all, uncheck *Manage over
   SSH*: the system is then monitored by SNMP only.

Catherium supports SHA, SHA-256 and SHA-512 for authentication and AES,
AES-256 and, for older firmware only, DES for privacy. MD5 is not offered.
QTS documents only the authentication choice (HMAC-MD5 or HMAC-SHA), not
its privacy algorithm, so the AES/DES choice may need a try.
The detail page then shows disks (slot, model, capacity, SMART state,
temperature), RAID groups, storage pools, volumes with usage, fans, power
supplies and temperatures, plus graphs for temperatures, fans, volume usage
and per-interface traffic. Alerts fire for failing disks, degraded RAID
groups, pool or volume problems, fan and power supply failures and
temperatures above the thresholds (see *Alerts › Thresholds*).

The QNAP values come from the NAS-MIB (enterprise 24681) as documented by
QNAP and used by common monitoring tools. They were developed against the
TS-932PX MIB; if your model reports something odd, please open an issue
with the output of
`snmpwalk -v3 -l authPriv -u USER -a SHA -A … -x AES -X … NAS 1.3.6.1.4.1.24681`
(remove serial numbers).

## SNMP for other devices

Any device with SNMP (switches, routers, UPS, printers, Linux with
`snmpd`) can be added as an SNMP-only system. Catherium reads the standard
MIBs: system name and description, uptime, interfaces with 64-bit traffic
counters, HOST-RESOURCES storage and processor load, and, for Linux
`snmpd`, the UCD load averages and lm-sensors temperatures. Read-only access
is enough; give Catherium its own v3 user or community.

## Other NAS systems

- **TrueNAS SCALE**, **OpenMediaVault**, **Unraid** are Linux systems:
  create the user with the system's own UI where `/etc` is managed by it
  (TrueNAS, Unraid), then add the key as for QNAP.
- **Synology DSM**: similar to QNAP (SSH for administrators only); use
  *Password* or *Private key* with an administrator account for now.
