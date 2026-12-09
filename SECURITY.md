# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's *Report a
vulnerability* button (Security › Advisories) of this repository. Do not
open public issues for security problems.

Include the version (`catherium version`), a description, steps to
reproduce and the impact you expect. We aim to acknowledge reports within
7 days and to publish a fix within 90 days; we will credit you in the
advisory unless you prefer otherwise.

## Supported versions

Only the latest release receives security fixes until 1.0.

## Verifying releases

Every release contains `SHA256SUMS` and `SHA256SUMS.sig`, an Ed25519
signature made by the release workflow with a key that exists only as a
GitHub secret. The public key is `deploy/release-signing-key.pub` and is
built into `install.sh` and `update.sh`, which refuse unsigned or tampered
releases:

```bash
openssl pkeyutl -verify -pubin -inkey release-signing-key.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum -c --ignore-missing SHA256SUMS
```

Releases also carry an SPDX SBOM and GitHub build provenance
(`gh attestation verify catherium-*.tar.gz --repo ArgonHC/Catherium`).

## Security model in brief

Catherium protects the credentials that reach your systems and the right
to use them.

| Asset | Protection |
|---|---|
| Catherium's SSH private key, system passwords and keys | AES-256-GCM under sub-keys of a master key that exists only in memory after unseal |
| Master key | unlocked with the unseal passphrase (Argon2id, 128 MiB), the recovery key or an optional TPM2-bound systemd credential |
| TOTP secrets, TLS key, audit MAC | encrypted with the app key, an encrypted systemd credential |
| Login | Argon2id password hashes, mandatory TOTP, lockout and rate limiting, step-up re-authentication |
| Web UI | HTTPS only, CSP without inline code, CSRF token plus origin checks, `__Host-` session cookie, HSTS |
| Managed systems | dedicated user without password or sudo, `restrict` key options, optional `from=`, pinned host keys |
| Audit trail | HMAC hash chain, verifiable in the UI and with `catherium audit verify` |
| Service | unprivileged user, hardened systemd unit, signed releases |

### What Catherium does not protect against

- **Root on the Catherium host while it is unsealed** can read the master
  key from memory and use every stored credential. Harden the host
  ([docs/HARDENING.md](docs/HARDENING.md)).
- **A compromised managed system** can feed Catherium false data. Output is
  parsed defensively (size limits, no shell evaluation, HTML escaping), but
  displayed values are only as trustworthy as the system they come from.
- **Users of Catherium** all have full rights in 0.1. Give accounts only
  to people you would give the SSH key to.
- **Auto-unseal** trades protection of a stolen machine for convenience.

## Cryptography

Only Go's standard library and `golang.org/x/crypto` (SSH, Argon2, HKDF):
AES-256-GCM, Ed25519, ECDSA P-256 (bootstrap certificate), HMAC-SHA256,
TLS 1.2+ with AEAD cipher suites. No custom primitives.
