# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Instead, report them privately using GitHub Security Advisories:

- **Private Vulnerability Reporting:** https://github.com/tobias-maslowski/skill-auth-proxy/security/advisories/new

Please include as much of the following as you can:
- Affected version or commit SHA and OS/Node.js version
- Profile (`Standard` or `Hardened`) and relevant `hosts.json` configuration (with secrets redacted)
- Minimal reproduction steps and observed vs. expected behavior
- Impact assessment (e.g., credential disclosure, origin/policy bypass, sandbox escape)

## Supported Versions

`skill-auth-proxy` is currently pre-1.0 (`0.x`). Security fixes are applied to the latest `0.x` release on `main`.

## Security Model & Hardening

For the full tiered threat model, security controls, and macOS Hardened Profile documentation, see [`docs/SECURITY.md`](docs/SECURITY.md).
