# Changelog

All notable changes to oppacrypt-cli are documented here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and oppacrypt-cli
follows [Semantic Versioning](https://semver.org/). Up to v0.4.0 the tool was
called IronyKeys; the entries below 0.5.0 keep the names of their time.

The release workflow parses the `## [X.Y.Z] - <date>` section of the tagged
version as the GitHub release notes.

## [Unreleased]

### Added
- `install.sh --sha256-amd64 HEX` and `--sha256-arm64 HEX`: the binary for this
  CPU must have this SHA-256, or the installer stops before running it.
  Another project can use them to pin the exact binary that it installs.

### Security
- `install.sh` with `OPPACRYPT_POLKIT=1` now needs one of these checksums or
  `OPPACRYPT_VERIFY_ATTESTATION=1`. Before, it trusted the `SHA256SUMS` of the
  release alone, and whoever can replace the binary in a release can replace
  that file too. The binaries of the releases are unchanged.

## [0.6.2] - 2026-12-20

Desktop use through `pkexec` works again on current systems, such as Omarchy.

### Fixed
- `open`, `close` and `create` work through `pkexec` of polkit 128 again. That
  version also sets `SUDO_UID`, and oppacrypt-cli refused to run with "both
  SUDO_UID and PKEXEC_UID are set". It still refuses if the two differ.
- The system password popup says which password it wants: the sudo
  password of the computer, not the vault password. In English, German and
  Traditional Chinese.
- `install.sh` makes polkit read the policy after the first install. Before,
  polkit did not know it until its next restart.

## [0.6.1] - 2026-12-20

Fixes from a security audit of 0.6.0. The audit found no way to become root or
to reach another user's vault.

### Fixed
- Ctrl-C during `create` or `open` could leave the decrypted device behind
  without a record, and `status` said that no vault was open.
- A vault could be opened a second time through a hard link. Two writable
  devices over one file can destroy its data.
- With a strict umask such as `077`, `sudo oppacrypt-cli open` hid the state
  directory: `status` without root, and the desktop plugin, saw no open vault.
- `status` reports an error when it cannot read the state directory, instead of
  saying that nothing is open.

### Security
- `ext4` vaults are mounted with `errors=remount-ro`. Before, the vault itself
  chose how the kernel reacts to errors, and one choice is a kernel panic.
- `losetup`, `dmsetup`, `mount` and the other system programs are started only
  from `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`. Before, the search used the
  caller's `PATH`. `pkexec` and most `sudo` setups replace that `PATH` anyway.
- A vault can no longer share its device name with a running `create`.

## [0.6.0] - 2026-12-20

Desktop polkit (`pkexec`) support and machine-readable JSON status. The vault
format, exit codes, and `sudo` / direct-root behaviour are unchanged.

### Added
- `InvokingUser()` now recognizes `PKEXEC_UID` alongside `SUDO_UID` when
  running as root, records how the caller entered (`direct`, `sudo`,
  `pkexec`), and refuses ambiguous or malformed UID environment variables.
- Runtime state files under `/run/oppacrypt/<name>.json` now record the
  owner's `uid`. Existing v0.5.0 state files without `uid` remain readable,
  while `pkexec` `close` refuses them and prints the `sudo` command.
- `status --json [<vault>...]` outputs a rootless, schema-versioned JSON
  object (`schema: 1`) listing live open vaults (with `uid`) and per-path
  states (`closed`, `open`, `open-elsewhere`, `missing`, `unreadable`).
  Plain `status` and `status --quiet` remain byte-identical to v0.5.0.
- `polkit-policy` prints the embedded polkit XML policy (`open` and `create`
  require `auth_admin`; `close` allows `yes` in an active local session).
- `install.sh` gained opt-in `OPPACRYPT_POLKIT=1` (off by default, requires
  the default `/usr/local/bin` directory, shown by `--dry-run`) to install
  the policy to `/usr/local/share/polkit-1/actions/dev.0xwulf.oppacrypt.policy`
  as `root:root` mode `0644`.

### Security
- Strict `pkexec` mode: restricts subcommands to `open`, `close` and
  `create`; requires absolute vault paths and disallows custom mountpoints;
  opens/creates vault files, parent directories and `~/Oppacrypt/<name>`
  under the caller's `fsuid`/`fsgid`/groups on an isolated OS thread with
  symlink rejection (`RESOLVE_NO_SYMLINKS` / `O_NOFOLLOW`); attaches the
  checked file descriptor directly via `LOOP_SET_FD` ioctl; mounts directly
  onto `/proc/self/fd/<fd>` with pre/post `readlink` verification.
- `close` under `pkexec` works only on vaults recorded for the calling `uid`.
  It finds the mount by device, unmounts through a directory descriptor
  without following symlinks, and leaves a loop device alone that no longer
  serves the vault. Swapping `~/Oppacrypt` for a symlink while `close` runs
  cannot make it unmount anything else.
- `OPPACRYPT_POLKIT=1` refuses when `/usr/local/bin`, or a directory above it,
  can be changed by anyone but root: the policy lets `close` run as root
  without a password, so a replaceable binary would be a root shell.
- Documented the `pkexec` threat model in `SECURITY.md` and desktop setup in
  `docs/GUIDE.md`.

### Fixed
- Reading passwords from `--password-fd` now reads directly from the
  supplied file descriptor instead of wrapping it in `os.NewFile`, preventing
  Go GC finalizers from closing caller-owned descriptors during in-process
  test runs.

## [0.5.0] - 2026-12-20

**IronyKeys is now oppacrypt-cli.** The vault format, the options and the exit
codes are unchanged, and existing vaults open as before. Close open vaults with
`ironykeys` before you switch: see "Coming from IronyKeys" in `docs/GUIDE.md`.

### Changed
- **Breaking:** the command is `oppacrypt-cli` (was `ironykeys`), also in the
  first line of `version` and in every message.
- **Breaking:** the default mountpoint is `~/Oppacrypt/<name>` (was
  `~/IronyKeys/<name>`), the mapping `/dev/mapper/oppacrypt-<name>`, and the
  state directory `/run/oppacrypt/`.
- **Breaking:** release assets are named `oppacrypt-cli-linux-<arch>`, and the
  installer variables start with `OPPACRYPT_` (was `IRONYKEYS_`). `install.sh`
  installs v0.5.0 and later.
- New vaults get the filesystem label `OPPACRYPT` (exFAT) or `Oppacrypt`
  (ext4). Existing vaults keep theirs.
- Repository and Go module: `github.com/hexawulf/oppacrypt-cli`. GitHub
  redirects the old address.

### Fixed
- `install.sh`: when `/usr/local/bin` itself is writable by the user (as on
  GitHub's runners or some Homebrew-on-Linux setups), the warning no longer
  suggests "the default /usr/local/bin"; it suggests a root-only directory
  such as `/usr/local/sbin`. The installer is served from `main`, so this
  needs no new release.

## [0.4.0] - 2026-12-07

A one-line install. No change to the vault format or to any command.

### Added
- `install.sh`: `curl -fsSL https://raw.githubusercontent.com/hexawulf/ironykeys/main/install.sh | sh`
  installs the latest release. POSIX `sh` (dash, bash, zsh, BusyBox ash) with
  `curl` or `wget`. It picks `amd64` or `arm64`, always checks the binary
  against the release's `SHA256SUMS`, checks the GitHub build attestation with
  `IRONYKEYS_VERIFY_ATTESTATION=1`, runs the binary once to confirm its
  version, and installs it root-owned to `/usr/local/bin` through a temporary
  file and a rename. It runs as you and uses `sudo` only for that last copy.
  Options: `--version`, `--dir`, `--dry-run`. It warns about missing system
  tools, a directory off the `PATH` or outside `sudo`'s `secure_path`, and a
  directory that a non-root user can write to.
- `TestInstallScript` runs the installer under every POSIX shell on the host
  against an offline `file://` release mirror; `TestInstallScriptMatchesRelease`
  keeps its asset names in step with the Makefile and the release workflow.
- CI shellchecks `install.sh` and dry-runs it against the live latest release.
- Release: a read-only `verify-install` job installs every published release
  through `install.sh` (checksum and attestation) and checks the installed
  version. The release contract test pins all of this.

### Changed
- README and guide rewritten around the one-line install. The guide has a new
  Install chapter: what the script does step by step, options, manual
  download, upgrade and uninstall.

## [0.3.1] - 2026-12-04

The first published release of the 0.3 line. The `v0.3.0` tag exists but was
never released: its publish job failed (see Fixed), and tags are never moved.
Everything listed under 0.3.0 below ships in this release: a published
security audit (0 Critical/High; PIM cap and `O_NOFOLLOW` chown fixes),
tag-driven releases with SBOMs, `SHA256SUMS` and build attestations, a
black-box E2E suite, header fuzzing, cryptsetup interop in CI, and a short
README with the full reference in `docs/GUIDE.md`.

### Fixed
- Release: the publish job's SBOM tool (`syft` v1.57.2) needs Go 1.26.8 or
  newer, but CI installed the `go.mod` version, 1.26.0, so `v0.3.0` stopped
  before anything was published. CI now runs the same SBOM step on every
  PR, and a contract test keeps the two versions equal.

### Security
- `go.mod` now requires Go 1.26.8, so CI and release binaries are built with
  the standard-library security fixes released since Go 1.26.0. The contract
  test fails if it drops below that.

## [0.3.0] - 2026-12-04 (tagged, not released)

### Added
- Black-box E2E suite (`cmd/ironykeys/e2e_test.go`) that runs the compiled
  binary rootless — `IRONYKEYS_BIN=<release asset>` runs the same suite
  against a released binary. Wired into CI.
- Cryptsetup-only interop tests in CI (`interop-ci` job, `TestCryptsetupOnly`).
- Native Go fuzzing of header parse/decrypt (`FuzzHeaderDecrypt`) with a
  short `-fuzztime` run in CI.
- `release.yml`: tag-driven releases with a gate job (lint, vet, race tests,
  pinned `govulncheck` = 0, tag == version, reproducible `make dist`, E2E)
  before a publish job (CycloneDX SBOM per binary, `SHA256SUMS`,
  build-provenance attestation, `gh release create --verify-tag`).
- `govulncheck` (pinned v1.10.0) as a CI job and as a release gate.
- A stdlib-only contract test (`release_contract_test.go`, run by plain
  `go test ./...`) that pins the release workflow's security properties.
- Security audit `docs/security/SECURITY_AUDIT_2026-12-04.md` (six layers,
  no open Critical/High).
- Attribution footer in `ironykeys help`; "Try it in 60 seconds (no root)"
  and release-verification sections in the README.

### Security
- PIM is now capped at VeraCrypt's maximum (2,048,484), removing an
  unbounded PBKDF2 CPU DoS and an int64 overflow that silently derived a
  wrong iteration count.
- `create` now re-opens the created vault with `O_NOFOLLOW` and chowns the
  open file descriptor, so a symlink swapped into a writable directory
  cannot redirect the chown.
- `SECURITY.md` contact changed to `dev@0xwulf.dev` with private
  vulnerability reporting.

### Changed
- The Makefile derives `VERSION` from `cmd/ironykeys/main.go` (single
  source of truth) and gained a `print-version` target.
- The README is now a short landing page; the full reference (commands,
  passwords under `sudo`, exit codes, backups, security model,
  troubleshooting, testing) moved to `docs/GUIDE.md`.
- Release titles keep the tag's `v` ("IronyKeys v0.3.0"), and releases are
  attested with `actions/attest-build-provenance` v4.2.2.

## [0.2.0] - 2026-11-17

### Added
- `passwd`: change the vault password (and optionally the PIM) in place by
  re-encrypting both headers with fresh random salts; no root needed,
  refuses to run while the vault is open, `--dry-run` supported.
- `header-restore`: repair a damaged primary or backup header from the
  intact one, in place, with a fresh salt; verifies both headers afterwards.
- Verification speed, memory locking (`mlockall`) and session hardening.

## [0.1.0] - 2026-11-17

### Added
- `create` (fixed-size vault file in the VeraCrypt format, exFAT/ext4/none),
  `open`, `close`, `status` (with `--quiet` exit-code contract for backup
  scripts), `verify`, `info`, `version`.
- VeraCrypt-compatible known-answer fixture `testdata/ref-aes-sha512.vc` and
  root-only interop tests against VeraCrypt and `cryptsetup`.
- CI (gofmt, golangci-lint, vet, race tests, cross-compile), Dependabot and
  `SECURITY.md`; hand-made releases `v0.1.0`/`v0.2.0` with
  `ironykeys-linux-{amd64,arm64}` + `SHA256SUMS`.
