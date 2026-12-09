# Contributing

Thanks for your interest in Catherium!

- **Security problems**: please do not open an issue; see [SECURITY.md](SECURITY.md).
- **Bugs and ideas**: open an issue with the version (`catherium version`),
  the distribution of the Catherium host and of the affected system, and
  what you expected.

## Development

Go 1.26.12 or newer. No CGO, no services needed.

```bash
make build      # ./catherium
make check      # gofmt, go vet and tests
make test       # tests with the race detector
```

The tests start an in-process SSH server (`internal/testutil`), so the
whole path from scheduler to parser is tested without real machines.
Parser tests use fixtures recorded on Debian, Proxmox and BusyBox/QNAP;
when you add support for a platform, add its output as a fixture.

## Guidelines

- Code, comments, UI text and documentation are in English.
- Keep dependencies few and well-known; justify new ones in the pull request.
- Commands sent to managed systems must be POSIX `sh` and BusyBox
  compatible, read-only unless the feature is explicitly about changing
  something, and must not contain values from user input without strict
  validation.
- Every state-changing action writes an audit entry.
- No inline JavaScript or styles (the CSP forbids them).
- Run `shellcheck -S warning scripts/*.sh` after changing the scripts.

By contributing you agree that your contribution is licensed under the
Apache License 2.0.
