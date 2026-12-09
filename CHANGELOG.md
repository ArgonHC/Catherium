# Changelog

All notable changes are listed here. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0 minor versions may
change behaviour.

## v0.1.0 — unreleased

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
