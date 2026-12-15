# Updates, jobs and file transfers

Catherium 0.4 can install package updates, run commands on many systems at
once (on demand or on a schedule) and copy files from one system to another.
This page explains how each works, what rights it needs on the managed
systems and how to set it up.

## Contents

1. [Update management](#1-update-management)
2. [Jobs](#2-jobs)
3. [File transfers](#3-file-transfers)
4. [Alerts](#4-alerts)
5. [Configuration](#5-configuration)
6. [Troubleshooting](#6-troubleshooting)

## 1. Update management

### How it works

Catherium's service user on a managed system (by default `catherium`) has
**no** administrative rights. Checking for and installing updates needs
root, so Catherium uses one small, fixed helper script instead of general
sudo rights:

- `/usr/local/sbin/catherium-pkg`, owned by root, accepts exactly five
  actions and no other arguments:

  | Action | What it does |
  |---|---|
  | `check` | refreshes the package lists and prints the available updates (marked when they are security updates) and whether a reboot is required |
  | `upgrade` | installs all available updates non-interactively |
  | `upgrade-security` | installs only security updates |
  | `reboot` | reboots in one minute (`shutdown -r +1`) |
  | `version` | prints the script version and the package manager |

- `/etc/sudoers.d/catherium` allows the service user to run exactly these
  five command lines as root, without a password:

  ```
  Defaults:catherium !requiretty
  catherium ALL=(root) NOPASSWD: /usr/local/sbin/catherium-pkg check, /usr/local/sbin/catherium-pkg upgrade, /usr/local/sbin/catherium-pkg upgrade-security, /usr/local/sbin/catherium-pkg reboot, /usr/local/sbin/catherium-pkg version
  ```

  sudo compares the full command line, so `catherium-pkg check; id` or any
  other argument is refused. The service user cannot install or remove a
  chosen package, run a shell as root or change the script (it is owned by
  root and not writable for anybody else).

Supported package managers:

| Package manager | Distributions | Security-only updates |
|---|---|---|
| apt | Debian, Ubuntu, Proxmox VE, Raspberry Pi OS | packages from a `*-security` suite |
| dnf / yum | RHEL, Rocky, Alma, CentOS Stream, Fedora, Oracle Linux | `dnf upgrade --security` (needs update info in the repositories) |
| zypper | openSUSE, SLES | `zypper patch --category security` |
| apk | Alpine | not available (Alpine has no security metadata): installs all |

Changed configuration files are kept (`--force-confold` on Debian and
Ubuntu); new versions are written next to them as `.dpkg-dist` files.

QNAP QTS and other appliance systems are not supported: they update through
their own firmware and App Center. Catherium shows them as "not supported".

### Enabling it on a system

Open **Updates** → **Enable update management on a system** (or the
Updates page of one system) and copy the command. Paste it on the managed
system as a user with sudo rights (or as root). The command

1. checks that `sudo` is installed and that the service user exists,
2. writes `/usr/local/sbin/catherium-pkg` (root:root, 0755) through a
   temporary file,
3. writes the sudo rule to a temporary file, checks it with
   `visudo -cf` and only then moves it to `/etc/sudoers.d/catherium`
   (0440),
4. prints `catherium-pkg 1 apt` (version and package manager).

Running it again is safe; it replaces both files. If Catherium shows "old
catherium-pkg" for a system, a newer Catherium release changed the script:
run the command again.

Proxmox VE and minimal Debian installations do not include `sudo`. Install
it first: `apt install sudo`. Alpine: `apk add sudo`.

If Catherium logs in as `root` (not recommended), no sudo rule is needed;
the page also shows a command that installs only the script.

### Checking and installing

- Catherium checks every system with update management every 6 hours
  (`jobs.update_check`). **Check now** checks one or all systems at once.
- The **Updates** page lists all systems with SSH: security updates first,
  the number of updates, the package manager and "reboot required".
  The page of one system lists every package with its installed and new
  version.
- **Install** (one system) or **Install all updates everywhere** /
  **Install security updates everywhere** start a job run. You see the
  live output of the package manager per system; after the run the list
  is checked again.
- **Reboot** asks for your password and code again and reboots the system
  one minute later.
- To install updates automatically, create a job of the type **Install
  package updates** with a schedule, for example `30 3 * * *`, optionally
  only security updates and with "Reboot afterwards if required".

### Revoking it

```
sudo rm -f /etc/sudoers.d/catherium /usr/local/sbin/catherium-pkg
```

## 2. Jobs

A job is a saved task that runs on one or more systems:

| Type | What runs |
|---|---|
| Run a command | a POSIX shell script (`sh -c`), up to 64 KiB, as the system's Catherium user |
| Install package updates | `catherium-pkg upgrade` or `upgrade-security`, optionally followed by a reboot if required |
| Reboot | `catherium-pkg reboot` |
| Transfer files | see [File transfers](#3-file-transfers) |

**Targets** are single systems, tags (all systems with the tag at the time
of the run) or all systems. Disabled systems and systems whose host key is
not confirmed are listed as "skipped".

**When**: on demand only, or on a schedule given as a cron expression in
Catherium's local time zone:

| Expression | Meaning |
|---|---|
| `30 3 * * *` | every day at 03:30 |
| `0 4 * * sun` | Sundays at 04:00 |
| `0 2 1 * *` | on the 1st of each month at 02:00 |
| `*/15 * * * *` | every 15 minutes |
| `0 9-17/4 * * mon-fri` | weekdays at 09:00, 13:00 and 17:00 |
| `@daily`, `@weekly`, `@monthly` | macros |

Fields are minute, hour, day of month, month and weekday; lists (`1,15`),
ranges (`1-5`), steps (`*/10`) and names (`jan`, `mon`) work as in cron. If
both the day of month and the weekday are restricted, a day matches when
either matches. A scheduled run is skipped (and logged) while the previous
run of the same job is still running. Scheduled jobs do not run while
Catherium is sealed.

**Runs**: every run is recorded with its trigger (by hand or schedule), the
user, and per system the status, exit code, duration and the last 256 KiB of
output (`jobs.max_output`). The run page shows the output while the run is
in progress and can cancel it. Runs are kept for 90 days (`jobs.retain`).
Up to 4 systems are worked on at the same time per run (`jobs.workers`), and
every system has its own time limit (1 minute to 24 hours, default 30
minutes).

**Run once without saving** runs what is in the form without creating a job,
for one-off commands.

**Step-up confirmation**: saving or running commands, transfers and reboots
needs a password and TOTP confirmation from the last 5 minutes. If it is
older, the form stays filled in and links to the confirmation page.

Commands run with the rights of the user Catherium logs in with, **not as
root**. They can read what that user can read and write to its home
directory. Grant additional rights deliberately (for example group
membership for `docker`, or your own narrow sudo rules).

## 3. File transfers

A transfer copies a file or directory from a source system into a directory
on a destination system: `/data/photos` into `/backup` ends up as
`/backup/photos`. The destination directory is created if missing. Files
are read on the source and written on the destination with the rights of
the Catherium user on each system.

### Relay through Catherium

`tar` on the source writes the archive to its standard output; Catherium
streams it over the two SSH connections into `tar` on the destination.

- Works between any two systems, even if they cannot reach each other.
- Needs only `tar` (GNU tar or BusyBox) on both systems.
- Always copies everything; the data passes through Catherium's network
  connection (but is not stored on its disk).

**Buffer on Catherium** (option of relay transfers): the archive is first
written completely to a temporary file in Catherium's temporary directory
(*Settings › Temporary directory*, e.g. `/mnt/tmp`) and then sent to the
destination. Use it when the destination is slow or only reachable later
in the run, or to keep the source's read phase short. Catherium logs the
directory and its free space, stops before the disk is full (it keeps 5 %
of the file system, at most 1 GiB, free) and deletes the file afterwards.

### Direct with rsync

The source connects to the destination itself and runs `rsync -a`:

1. Catherium creates a new Ed25519 key pair for this one run.
2. It appends the public key to the destination user's
   `~/.ssh/authorized_keys` with the options
   `from="<source addresses>",restrict,expiry-time="<end of the time limit + 10 minutes>"`
   and a comment `catherium-transfer-<run>-<random>`.
3. On the source it writes the private key and the destination's
   **confirmed host key** to a private temporary directory (mode 0700) and
   runs rsync over SSH with `StrictHostKeyChecking=yes`, so the source
   cannot be redirected to another host.
4. Afterwards the temporary directory is deleted on the source and the key
   line is removed from the destination, whether the transfer succeeded or
   not. If removing fails (destination unreachable), the key stops working
   at its expiry time anyway, and the run output says so.

- Copies only changes, so it is the better choice for large, repeated
  copies such as backups.
- Optionally deletes files at the destination that no longer exist at the
  source (`--delete`).
- Needs `rsync` on both systems and the `ssh` client on the source, the
  source must reach the destination's SSH port, and the destination needs
  OpenSSH 7.7 or newer (for `expiry-time`). The source addresses come from
  the system's address and its inventory; if none are known, the key is
  not limited by address (the run output notes this).

## 4. Alerts

| Event | Severity | When |
|---|---|---|
| `updates.security` | warning | security updates are available |
| `updates.available` | info | other updates are available |
| `updates.reboot` | warning | a reboot is required to finish updates |
| `job.failed` | warning | the last run of an enabled job failed, failed on some systems or was interrupted (resolved by the next successful run) |

Select them in notification rules under **Package updates** and **Jobs**.
The `info` alerts do not count in the alert badge.

## 5. Configuration

```toml
[jobs]
workers = 4             # systems worked on in parallel per run (1-64)
update_check = "6h"     # update check interval, "0s" = off (minimum 15m)
retain = "2160h"        # run history (90 days, minimum 24h)
max_output = 262144     # bytes of output kept per system and run
```

## 6. Troubleshooting

| Message | Cause and fix |
|---|---|
| "update management is not enabled on this system" | The script or the sudo rule is missing, or sudo asks for a password. Run the enable command on the system. Check with `sudo -u catherium sudo -n /usr/local/sbin/catherium-pkg version`. |
| "no supported package manager" | QNAP and other appliances; update them through their own interface. |
| "Could not get lock /var/lib/dpkg/lock-frontend" | Another package operation (often unattended-upgrades) is running. The next check or run succeeds. |
| Transfer: "Permission denied (publickey)" | The destination's sshd rejected the temporary key: OpenSSH older than 7.7, the source connects from an address that is not in its inventory (NAT), or `AuthorizedKeysFile` points elsewhere. Use the relay mode. |
| Transfer: "Host key verification failed" | The source reached a different host than the destination's confirmed key, for example through a different address. Check DNS and the destination's address in Catherium. |
| Transfer: "rsync is not installed" | Install rsync on both systems, or use the relay mode. |
| Commands fail with "Permission denied" | Commands run as the Catherium user, not as root. |
