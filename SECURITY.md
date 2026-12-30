# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.6.x   | :white_check_mark: |
| 0.5.x   | :white_check_mark: |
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

Issues in the installer (`install.sh`) are in scope too: it verifies every download against the release's `SHA256SUMS` before anything is written, and can also require a checksum that you pass in (`--sha256-amd64`, `--sha256-arm64`) or the GitHub build attestation (`OPPACRYPT_VERIFY_ATTESTATION=1`). It installs the polkit policy only with one of those two, because `SHA256SUMS` comes from the same release as the binary.

You can expect an initial acknowledgement within 72 hours.

The latest published audit is [docs/security/SECURITY_AUDIT_2026-12-04.md](docs/security/SECURITY_AUDIT_2026-12-04.md).

## Security Model & Known Limits

See [the guide — Security model and limits](docs/GUIDE.md#%EF%B8%8F-security-model-and-limits) and [SPEC.md](SPEC.md) for the documented threat model, cryptographic profile (`AES-256-XTS`, `PBKDF2-HMAC-SHA512`), and non-goals (e.g., XTS provides confidentiality without integrity/tamper detection).

### Desktop `pkexec` Threat Model (v0.6.0+)

When invoked through polkit (`pkexec`, detected via `PKEXEC_UID` with `euid == 0`), oppacrypt-cli treats the caller as an unprivileged desktop user and enforces a strict privilege boundary so root never lends filesystem rights to the caller:

- **Caller identity**: a set `PKEXEC_UID` always means the strict mode, also when `SUDO_UID` names the same user (`pkexec` of polkit 128 sets both). Refuses if the two name different users, or if either value is malformed or unresolvable.
- **Subcommand allowlist**: only `open`, `close`, and `create` may run under `pkexec`; all other subcommands are refused.
- **Path and mountpoint confinement**: vault paths must be absolute; custom mountpoints are refused (`open` always uses `~/Oppacrypt/<name>`).
- **Caller filesystem credentials**: vault files, parent directories for `create`, and `~/Oppacrypt/<name>` are opened/created on a dedicated locked OS thread with the caller's `fsuid`, `fsgid`, and supplementary groups (`SYS_SETGROUPS` + `SYS_SETFSGID` + `SYS_SETFSUID`); the OS thread is terminated on return so credentials cannot bleed across goroutines. Symlinks are rejected (`RESOLVE_NO_SYMLINKS` for `create` parents, `O_NOFOLLOW` for vault files and mountpoint directories below `$HOME`).
- **Descriptor-bound attach and mount**: the already-checked vault file descriptor is attached directly via `LOOP_SET_FD` ioctl (no second lookup by path), and `mount(2)` targets the checked mountpoint descriptor via `/proc/self/fd/<fd>` with pre- and post-mount `readlink` verification.
- **Scoped `close`**: `close` under `pkexec` requires a matching recorded `uid` in `/run/oppacrypt/<name>.json` (legacy v0.5.0 records without `uid` are refused with a `sudo` instruction), finds the mount by the mapping's own device number, and unmounts it relative to a directory descriptor opened without following symlinks (`RESOLVE_NO_SYMLINKS`, `UMOUNT_NOFOLLOW`). Renaming or replacing `~/Oppacrypt` while `close` runs cannot redirect it to another mount. A loop device that no longer serves the vault is left alone.
- **Polkit defaults**: `open` and `create` require `auth_admin` every time; `close` allows `yes` only for an active local session (`auth_admin` otherwise).
- **Root-only install directory**: because `close` needs no password in an active session, anyone who can replace `/usr/local/bin/oppacrypt-cli` could run their own program as root. `install.sh` refuses to install the policy unless that directory and everything above it belong to root and only root can write there. Keep it that way.
- **Interruptions**: `open`, `close` and formatting ignore Ctrl-C and similar signals once they change the system, so no decrypted device stays behind without a record. `SIGKILL` and a crash of the machine cannot be held off.
- **Visible to every local user**: which vaults are open, their file paths, mountpoints and owners. The kernel itself publishes this in `/proc/mounts` and `/sys/block`, so `/run/oppacrypt` and `status` do not hide it. Contents, passwords and keys are not visible.
- **What polkit does not prevent**: any process running as the same desktop user can read files inside a mounted vault while it is open.
