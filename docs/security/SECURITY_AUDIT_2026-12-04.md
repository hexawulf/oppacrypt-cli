# IronyKeys Security Audit — 2026-12-04

> IronyKeys was renamed to oppacrypt-cli in v0.5.0. This dated report keeps the names and paths it was
> written with: `cmd/ironykeys/` is now `cmd/oppacrypt-cli/`.

- Auditor: Mistral Vibe (autonomous run, runbook `2026-12-04-vibe-runbook-ironykeys-s-plus.md`)
- Scope: the whole repository at `integration/s-plus-0.3.0` (audit started on main `02abedd`)
- Method: six passes — (1) header parsing and crypto, (2) secrets in memory, (3) privileged
  operations, (4) crash safety of `passwd`/`header-restore`, (5) CLI input handling,
  (6) supply chain. Every finding was verified independently (reproducer or code read) before
  rating. Status: `fixed` = fix + regression test in this release; `deferred` = reason given.

## Summary

| Severity | Count | Fixed | Deferred |
|---|---|---|---|
| Critical | 0 | — | — |
| High | 0 | — | — |
| Medium | 3 | 3 | 0 |
| Low | 4 | 1 | 3 |
| Info | 2 | 0 | 2 |

No open Critical or High findings.

## Findings

| ID | Severity | Layer | Location | Finding | Exploit scenario / who can reach it | Status |
|---|---|---|---|---|---|---|
| IK-01 | Medium | 1 (crypto/KDF) | `internal/kdf/kdf.go` `Iterations` | No upper bound on PIM. `15000 + pim*1000` overflows `int64` for huge `--pim`, and `pbkdf2.Key` returns **no error** for `iter <= 0` (verified against Go 1.26.8), so an overflowing PIM silently derives a key with a wrong iteration count; a merely large PIM (`--pim 1000000000`) is an unbounded PBKDF2 CPU DoS. VeraCrypt caps PIM at 2,048,484 for non-system volumes. | Anyone who controls the command line (normally the vault owner, self-DoS); also anyone who can get an operator to run `verify` with a huge `--pim` on a shared vault file. | **fixed** — `MaxPIM = 2048484` cap in `Iterations` (also removes the overflow); regression rows in `internal/kdf/kdf_test.go` (`2048484` ok, `2048485`/`1<<40`/`math.MaxInt` rejected). Failing-first proof: `evidence/sec-kdf-fail-1.log`. |
| IK-02 | Medium | 3 (privileged ops) | `cmd/ironykeys/main.go` `cmdCreate` (was `os.Chown(pos[0], …)`) | After `create` wrote the vault, the path was re-resolved for the chown (and format): in a user-writable directory the invoking user can swap the path for a symlink in the window between creation and chown, making root chown/mkfs the symlink target. Practical impact is limited because `volume.Verify` must pass first, which requires the password the invoking user supplied — so the target is a vault of their own — but the check was missing. | Unprivileged invoking user of `sudo ironykeys create` in a directory they control, racing root. | **fixed** — new `openCreated()` re-opens with `O_RDWR|O_NOFOLLOW`, fstats (regular file, expected size) and chowns the open fd (`cf.Chown`); regression test `TestOpenCreated` (symlink/wrong-size/missing rejected). Failing-first proof that a plain open follows the swap: `evidence/sec-symlink-fail-1.log`. Residual path race on `losetup`/`mount` tracked as IK-04. |
| IK-03 | Low | 2 (secrets in memory) | `internal/kdf/kdf.go` `HeaderKey` | `string(password)` creates an unzeroable copy of the password that survives until process exit (stdlib `pbkdf2.Key` takes a string). | Local memory disclosure while the process runs (root or same-user only). | deferred — inherent to the stdlib API; password buffers themselves are `clear()`ed, `mlockall` is best-effort, and docs/GUIDE.md states the limit. |
| IK-04 | Low | 3 (privileged ops) | `internal/session/session.go` `resolve`/`attach`/`Open` | Residual TOCTOU: the vault path and mountpoint are re-resolved by path for `losetup`/`mount`. | Needs root, or a file that passes header verification under a known password (see IK-02 analysis). | deferred — closing it fully means passing fds to losetup/mount, a larger refactor; rated Low because the verify gate bounds the impact. |
| IK-05 | Low | 4 (crash safety) | `internal/session/session.go` `writeState` | State JSON is written via temp+rename but not fsynced; a power loss can leave a truncated file, making `status` fail until the stale file is removed. | Power loss at the wrong moment; self-healing on reboot (`/run` is tmpfs). | deferred — cosmetic availability issue, no secrets involved. |
| IK-06 | Info | 1 (crypto) | `internal/volume/volume.go` `CheckProfile` | `MinProgVersion` and reserved header fields are parsed but not validated. | None — IronyKeys does not rely on them. | deferred — validating `MinProgVersion` would wrongly reject vaults from older VeraCrypt versions; byte-compatibility is the contract (`testdata/ref-aes-sha512.vc` pins the accepted profile). |
| IK-07 | Medium | 6 (supply chain) | `.github/workflows/`, `SECURITY.md`, GitHub settings | Releases were made by hand (no SBOM, attestation, vulnerability gate, no `release.yml`); no `govulncheck` in CI; `SECURITY.md` listed the wrong contact and only 0.2.x; Dependabot alerts / private reporting / secret scanning were off (settings, operator-owned). | Anyone shipping or receiving a release; settings are reachable only by repo admins. | **fixed** by the A2/A3/A5 items of this release: `release.yml` (gate → publish, SBOM, SHA256SUMS, attest-build-provenance, govulncheck gate), `govulncheck` in `ci.yml`, `SECURITY.md` contact `dev@0xwulf.dev` + 0.3.x. Settings commands for the operator are in `FINAL-REPORT.md` (GAP-8). |
| IK-08 | Low | 3 (privileged ops) | `internal/session/session.go` `Format` | The temporary mapping `ironykeys-format-<pid>` can collide with a user vault literally named `format-<pid>`; `dmsetup create` then fails cleanly and nothing is destroyed. | The invoking user naming their own vault that way. | deferred — fails safe, no security impact. |

## Layer notes (what was checked and found sound)

1. **Header parsing / crypto** — `header.Decrypt` requires exactly 512 bytes, AES-256-XTS key pinned to
   64 bytes (`xts.NewCipher` would silently accept 32 — checked, `newCipher` rejects), magic + both
   CRC-32s verified before any field is read, all field reads are fixed offsets inside the 512-byte
   buffer (no OOB), salt is 64 bytes from `crypto/rand`, master key rejected if its XTS halves are
   equal, profile check (`CheckProfile`) pins version/hidden/flags/sector size/offsets/sizes against
   the file layout. Native fuzzing added (Track B) to keep it that way.
2. **Secrets in memory** — password, derived header key, master key and the dm-crypt table are
   `clear()`ed on every path (`defer clear(...)`, `Result.Wipe`, `Header.Wipe`); the master key reaches
   `dmsetup` on stdin, never in argv; `mlockall(MCL_CURRENT|MCL_FUTURE)` best effort; no error message
   contains password or key material. Only IK-03 (stdlib string copy) remains, documented.
3. **Privileged operations** — all system tools run with a fixed `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and
   `LC_ALL=C` (`tool()`), names are constants; mount options are `nodev,nosuid,noexec` (+`ro` when
   asked, `uid/gid/umask=077` for exFAT); ext4 root dir owned by the invoking user mode 700; the vault
   is created `O_EXCL` mode 600; vault names are regex-validated before use in mapping/state paths
   (`CheckName`, `List` re-validates); state files hold no secrets; `close` refuses busy mountpoints
   and undoes partial opens. IK-02 fixed, IK-04/IK-08 deferred as above.
4. **Crash safety** — `create` fills random data first and writes the backup header before the primary,
   so an interrupted run leaves a file that does not verify and is removed; `passwd`/`header-restore`
   write the backup header first, fsync, then re-verify both headers; a torn 512-byte header write is
   caught by the CRCs and repairable from the other copy; the data area is never touched.
5. **CLI input handling** — `--password-fd` validates the descriptor (pipe/socket/regular file not under
   `/proc` or `/sys`; devices and closed fds refused — the sudo fd-reuse bug class from
   `.learnings/LEARNINGS.md`), reads are length-capped (`MaxPasswordLen+2`), sizes are bounds-checked
   (`parseSize`, `CheckLayout`), names regex-checked; black-box E2E covers the exit-code contract.
6. **Supply chain** — CI actions SHA-pinned with `persist-credentials: false`, `contents: read`,
   Dependabot (gomod+actions); this release adds `govulncheck` to CI and the gated `release.yml`
   (IK-07). `govulncheck v1.10.0` on main: 0 vulnerabilities in shipped code.
