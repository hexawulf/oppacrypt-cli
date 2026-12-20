# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.4.x   | :white_check_mark: |
| 0.3.x   | :white_check_mark: |
| 0.2.x   | :white_check_mark: |
| < 0.2   | :x:                |

## Reporting a Vulnerability

oppacrypt-cli handles encryption keys, volume headers, and privileged Linux block-device operations (`dm-crypt`, `losetup`, `mount`). Please do **not** open public GitHub issues for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**, [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing/privately-reporting-a-security-vulnerability)) or email `dev@0xwulf.dev` with:

- A description of the vulnerability and its impact
- Reproduction steps or a minimal proof of concept
- Affected oppacrypt-cli version (`oppacrypt-cli version`), OS, and Go version

Issues in the installer (`install.sh`) are in scope too: it verifies every download against the release's `SHA256SUMS` before anything is written, and can also require the GitHub build attestation (`OPPACRYPT_VERIFY_ATTESTATION=1`).

You can expect an initial acknowledgement within 72 hours.

The latest published audit is [docs/security/SECURITY_AUDIT_2026-12-04.md](docs/security/SECURITY_AUDIT_2026-12-04.md).

## Security Model & Known Limits

See [the guide — Security model and limits](docs/GUIDE.md#%EF%B8%8F-security-model-and-limits) and [SPEC.md](SPEC.md) for the documented threat model, cryptographic profile (`AES-256-XTS`, `PBKDF2-HMAC-SHA512`), and non-goals (e.g., XTS provides confidentiality without integrity/tamper detection).
