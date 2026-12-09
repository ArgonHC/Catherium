# Adding systems

Catherium manages systems **agentless**: it connects over SSH and runs
short POSIX shell commands (`cat /proc/…`, `df`, `ip`, `date`, …). Nothing
is installed on the target, nothing listens on it.

## What a target needs

- An SSH server reachable from Catherium.
- A POSIX shell (`/bin/sh`: dash, bash, BusyBox ash all work).
- Linux `/proc` and `/sys`. Optional tools improve the details: `ip` (or
  `ifconfig`), `df`, `resolvectl`, `chronyc`/`timedatectl`, `getent`.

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
  re-allows a terminal for the web terminal planned for 0.3.
- If you set *Settings › Allowed source addresses*, the key also gets
  `from="…"`, so it only works from Catherium's address.
- It is idempotent: running it again replaces the key.
- From 0.4 on (update manager) an optional, narrow sudoers file will allow
  exactly the package manager commands — shown separately, so you decide.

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
Volumes, RAID state, disk temperatures and fans come with **SNMP in 0.2**,
because QTS exposes them reliably only there.

## Other NAS systems

- **TrueNAS SCALE**, **OpenMediaVault**, **Unraid** are Linux systems:
  create the user with the system's own UI where `/etc` is managed by it
  (TrueNAS, Unraid), then add the key as for QNAP.
- **Synology DSM**: similar to QNAP (SSH for administrators only); use
  *Password* or *Private key* with an administrator account for now.
