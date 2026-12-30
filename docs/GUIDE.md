<p align="center">
  <img src="assets/oppacrypt.png" width="120" alt="Oppacrypt avatar: a teal robot helmet with a glowing visor and a padlock">
</p>

# 📘 oppacrypt-cli guide

The full reference. The short version is the [README](../README.md); the format and design are in [SPEC.md](../SPEC.md).

---

## ⚙️ Requirements

- Linux on `amd64` or `arm64`, with `dm-crypt` and loop devices (any mainstream distribution kernel). Other CPUs: [build from source](#️-build-from-source).
- Root, through `sudo`, for `open`, `close` and for formatting in `create`. `verify`, `passwd`, `header-restore`, `info`, `status` and `create --fs none` need no root.
- Standard system tools: `losetup`, `dmsetup`, `blkid`, `mount`, `umount`, plus `mkfs.exfat` (package `exfatprogs`) or `mkfs.ext4` (package `e2fsprogs`) for the filesystem you choose.
- Kernel exFAT support for exFAT vaults (in mainline since Linux 5.7).

On Debian or Ubuntu:

```bash
sudo apt install dmsetup exfatprogs e2fsprogs util-linux
```

---

## 📥 Install

### One line

```bash
curl -fsSL https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh | sh
```

What [`install.sh`](../install.sh) does, in order:

1. Picks the build for your CPU: `oppacrypt-cli-linux-amd64` or `oppacrypt-cli-linux-arm64`. It stops on any other OS or CPU.
2. Finds the latest version through GitHub's `/releases/latest` redirect. No API token, no rate limit.
3. Downloads the binary and the release's `SHA256SUMS` over HTTPS (`curl`, or `wget` if there is no `curl`).
4. Stops unless the SHA-256 matches. With `--sha256-amd64` / `--sha256-arm64` the binary must also match the checksum you pass, and with `OPPACRYPT_VERIFY_ATTESTATION=1` it also runs `gh attestation verify`.
5. Runs the downloaded binary once and stops unless it reports the expected version.
6. Copies it to `/usr/local/bin/oppacrypt-cli` with mode `755`, through a temporary file and a rename, so a running copy is never half-replaced. If you are not root, only this step uses `sudo`.
7. Warns about missing system tools (`dmsetup`, `mkfs.exfat`, …) and about an install directory that is not on your `PATH`.

Nothing is written before step 6, so a failed check leaves your system as it was. The whole script runs from a `main` call on its last line, so a download cut off half-way does nothing. It is POSIX `sh` and runs under `dash`, `bash`, `zsh` and BusyBox `ash`.

### Options

Pass options after `sh -s --`:

```bash
curl -fsSL https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh | sh -s -- --version 0.6.2 --dry-run
```

| Option | Environment | Default | Does |
|---|---|---|---|
| `--version X.Y.Z` | `OPPACRYPT_VERSION` | latest release | install this version (a leading `v` is fine) |
| `--dir DIR` | `OPPACRYPT_INSTALL_DIR` | `/usr/local/bin` | install into `DIR` (absolute path) |
| `--sha256-amd64 HEX`, `--sha256-arm64 HEX` | | | the SHA-256 that the binary for this CPU must have (needs `--version`). Pass both, and one command fits both CPUs |
| `--dry-run` | | | print the version, URL and target, change nothing |
| `-h`, `--help` | | | show the help |
| | `OPPACRYPT_VERIFY_ATTESTATION=1` | off | also require the GitHub build attestation to verify (needs `gh`, logged in) |
| | `OPPACRYPT_POLKIT=1` | off | also install the polkit policy to `/usr/local/share/polkit-1/actions/dev.0xwulf.oppacrypt.policy` (requires default `/usr/local/bin`, and `--sha256-*` or `OPPACRYPT_VERIFY_ATTESTATION=1`) |
| | `NO_COLOR=1` | | plain output |

Keep the default directory. You run oppacrypt-cli with `sudo`, and `sudo` only finds programs in its `secure_path` (`/usr/local/bin` is in it on every mainstream distribution). A directory you can write to, such as `~/.local/bin`, also lets any program running as you replace the binary that root later runs. The installer warns in both cases.

`curl … | sudo sh` also works. Then the whole script runs as root, including the download.

### Read it first

```bash
curl -fsSLO https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh
less install.sh
sh install.sh
```

### Manual download

```bash
arch=arm64     # or amd64
curl -fLO https://github.com/hexawulf/oppacrypt-cli/releases/latest/download/oppacrypt-cli-linux-$arch
curl -fLO https://github.com/hexawulf/oppacrypt-cli/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify oppacrypt-cli-linux-$arch --repo hexawulf/oppacrypt-cli    # optional
sudo install -m 0755 oppacrypt-cli-linux-$arch /usr/local/bin/oppacrypt-cli
oppacrypt-cli version
```

### Upgrade

Run the install line again. It prints, for example, `Upgraded oppacrypt-cli 0.5.0 -> 0.5.1`. Close open vaults first, to be safe. Your vault files need no change: the format stays the same.

```bash
oppacrypt-cli status                 # nothing listed = nothing open
curl -fsSL https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh | sh
```

### Coming from IronyKeys

oppacrypt-cli was called IronyKeys up to v0.4.0. The vault format did not change, so every vault opens as before, with the same password and PIM. The names around it did:

| | IronyKeys (up to 0.4.0) | oppacrypt-cli (from 0.5.0) |
|---|---|---|
| Command | `ironykeys` | `oppacrypt-cli` |
| Default mountpoint | `~/IronyKeys/<name>` | `~/Oppacrypt/<name>` |
| Mapping | `/dev/mapper/ironykeys-<name>` | `/dev/mapper/oppacrypt-<name>` |
| State files | `/run/ironykeys/` | `/run/oppacrypt/` |
| Installer variables | `IRONYKEYS_*` | `OPPACRYPT_*` |

**Close every vault with the old command first.** `oppacrypt-cli close` does not know about vaults that `ironykeys` opened. (`oppacrypt-cli status <vault file>` does report such a vault as open, and `open` refuses to open it a second time.)

```bash
ironykeys status                     # must say: No vaults are open.
curl -fsSL https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh | sh
sudo rm /usr/local/bin/ironykeys     # the installer leaves the old binary alone
rmdir ~/IronyKeys                    # the old, now empty, default mount directory
```

Then change `ironykeys` to `oppacrypt-cli` in your scripts and aliases. Options and exit codes are the same. Releases up to v0.4.0 keep their original `ironykeys-linux-*` file names, so `install.sh` installs v0.5.0 and later only.

### Desktop use with polkit (`pkexec`)

Desktop integrations (such as the [Oppacrypt Omarchy plugin](https://github.com/hexawulf/oppacrypt)) invoke `/usr/local/bin/oppacrypt-cli` via `pkexec` instead of `sudo`. Install the binary and its polkit policy together:

```bash
curl -fsSL https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh | OPPACRYPT_POLKIT=1 sh -s -- --version 0.6.2 \
  --sha256-amd64 f6b7cafdf0809043a5cf0854853aa3e1e657125b7c189a7630d6e88328be5009 \
  --sha256-arm64 7cafbd9c4edf8d5226ee7f1d0913f17704223ba36eabcafbada8400b6b5a45c9
```

With the policy, the installer needs proof from outside the release that the binary is genuine: `SHA256SUMS` lies next to the binary, so whoever can replace one can replace the other. The two checksums above are that proof for 0.6.2. For any other release, use the build attestation (needs the GitHub CLI, `gh`, logged in):

```bash
curl -fsSL https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh | OPPACRYPT_VERIFY_ATTESTATION=1 OPPACRYPT_POLKIT=1 sh
```

The installer refuses if anyone but root can change `/usr/local/bin`, because the policy lets `close` run as root without a password.

Or inspect the embedded policy XML first:

```bash
oppacrypt-cli polkit-policy
```

The policy defines three actions for `/usr/local/bin/oppacrypt-cli`:

| Action | Subcommand | Active local session | Other sessions |
|---|---|---|---|
| `dev.0xwulf.oppacrypt.open` | `open` | `auth_admin` (every time) | `auth_admin` |
| `dev.0xwulf.oppacrypt.close` | `close` | `yes` (no prompt) | `auth_admin` |
| `dev.0xwulf.oppacrypt.create` | `create` | `auth_admin` (every time) | `auth_admin` |

Under `pkexec`, oppacrypt-cli runs in strict mode: only `open`, `close` and `create` are permitted, vault paths must be absolute, custom mountpoints are rejected (`~/Oppacrypt/<name>` only), vault and mountpoint filesystem operations run with the caller's own UID/GID/groups, `create` needs a path without symbolic links, and `close` only closes vaults owned by the calling UID.

To uninstall both the binary and the polkit policy:

```bash
oppacrypt-cli status                 # close every vault first
sudo rm /usr/local/bin/oppacrypt-cli /usr/local/share/polkit-1/actions/dev.0xwulf.oppacrypt.policy
```

### Uninstall

```bash
oppacrypt-cli status                 # close every vault first
sudo rm /usr/local/bin/oppacrypt-cli
```

Your vault files stay where they are. VeraCrypt and `cryptsetup` still open them (see [🛟 Opening a vault without oppacrypt-cli](#-opening-a-vault-without-oppacrypt-cli)).

---

## 🛠️ Build from source

You need Go 1.26.8 or newer (`sudo apt install golang-go` on a recent Debian or Ubuntu).

```bash
git clone https://github.com/hexawulf/oppacrypt-cli.git
cd oppacrypt-cli
make test       # unit tests, no root needed
make build      # produces ./oppacrypt-cli, statically linked
make install    # copies it to /usr/local/bin (uses sudo)
oppacrypt-cli version
```

Without `make`:

```bash
CGO_ENABLED=0 go build -o oppacrypt-cli ./cmd/oppacrypt-cli
sudo install -m 0755 oppacrypt-cli /usr/local/bin/oppacrypt-cli
```

`make dist` cross-compiles `dist/oppacrypt-cli-linux-arm64` and `dist/oppacrypt-cli-linux-amd64` with a `SHA256SUMS` file. The binary has no runtime library dependencies, so you can copy it directly to another host of the same architecture.

---

## 📖 Command reference

```text
oppacrypt-cli create         <vault> [--size 256M] [--fs exfat|ext4|none] [--pim N] [--dry-run]
oppacrypt-cli open           <vault> [<mountpoint>] [--read-only] [--name NAME] [--pim N]
oppacrypt-cli close          <vault|name>
oppacrypt-cli status         [<vault|name>] [--quiet]
oppacrypt-cli verify         <vault> [--pim N]
oppacrypt-cli passwd         <vault> [--pim N] [--new-pim N] [--dry-run]
oppacrypt-cli header-restore <vault> [--pim N] [--dry-run]
oppacrypt-cli info           <vault>
oppacrypt-cli version
```

`create`, `open`, `verify`, `passwd` and `header-restore` also take `--password-fd N` (see [🔑 Passwords, sudo and scripts](#-passwords-sudo-and-scripts)). Flags may come before or after the vault path.

### `create`

Writes a new vault and formats it.

| Option | Meaning |
|---|---|
| `--size` | Total file size. Takes `K`, `M` or `G` (powers of 1024). Minimum `4M`, default `256M`. Must be a multiple of 512 bytes. |
| `--fs` | Filesystem inside: `exfat` (default), `ext4`, or `none` for an unformatted vault. |
| `--pim` | VeraCrypt's Personal Iterations Multiplier. `0` (default) means the standard 500,000 iterations. If you set one, you need it every time you open the vault. |
| `--dry-run` | Check the path, size and free space, report, write nothing. |

How it works: the whole file is filled with random bytes first, and the two headers are written last. An interrupted run therefore leaves a file that does not verify, and a failed run removes the file it started. Before reporting success, `create` reads the vault back and verifies both headers.

Formatting needs root. `create --fs none` does not, and produces a valid vault that VeraCrypt or `cryptsetup` can format later.

About `256 KiB` of the file is used by the headers, so a `256 MiB` vault has a `268,173,312`-byte data area; the filesystem takes a little more.

**`exFAT` or `ext4`?**

| Feature | `exFAT` | `ext4` |
|---|---|---|
| Opens on Windows and macOS (through VeraCrypt) | Yes | No |
| Stores Unix owners and permissions | No | Yes |
| What you see | Every file is `rwx------`, owned by you | Real permissions; root directory is yours, mode `700` |

### `open`

Checks the password, attaches the file to a loop device, creates the `dm-crypt` mapping `/dev/mapper/oppacrypt-<name>` and mounts it.

| Option | Meaning |
|---|---|
| `<mountpoint>` | Where to mount. Default `~/Oppacrypt/<name>`. |
| `--name` | Vault name. Default: the file name without its extension. Allowed: letters, digits, `-`, `_`. |
| `--read-only` | Mount read-only. Nothing in the vault file changes. |
| `--pim` | The PIM given at creation, if any. |

Details:

- Mount options are `nodev,nosuid,noexec`. For `exFAT`, files belong to the user who ran `sudo`, with `umask=077`. `ext4` is always mounted with `errors=remount-ro`, whatever the vault asks for.
- An existing mountpoint must be an empty directory with nothing mounted on it. A mountpoint that `open` creates is removed again by `close`.
- If any step fails, the steps already taken are undone. Nothing is left mapped or mounted. Ctrl-C has no effect once the password is checked: the last steps take less than a second and always finish.
- A vault that is already open is refused, also under another name of the same file (a hard link).
- `open` checks the primary header first for speed. If the primary header is damaged, the backup header at the end of the file is used automatically and a warning is printed. Run `oppacrypt-cli header-restore` after closing the vault to repair the damaged header in place.

### `close`

Unmounts the filesystem, removes the mapping and detaches the loop device. Takes the vault name or the path of the vault file.

If something still uses the mountpoint (a shell whose current directory is inside it, an open file), `close` changes nothing and exits with code `4`. The vault stays fully usable; stop whatever is using it and try again.

### `status`

- `oppacrypt-cli status` lists the open vaults.
- `oppacrypt-cli status <vault|name>` says whether one vault is open.
- `oppacrypt-cli status --quiet <vault>` prints nothing and only sets the exit code: `4` if open, `0` if closed.
- `oppacrypt-cli status --json [<vault>...]` prints a single JSON object (schema version `1`) with `open` (every live recorded vault, including `uid`) and `vaults` (`closed`, `open`, `open-elsewhere`, `missing`, `unreadable`), exiting `0` whenever the query succeeds.

`status` needs no root. It reads the kernel's loop devices, so it also reports a vault that VeraCrypt or `cryptsetup` has open.

### `verify`

Checks the password against both headers in parallel and reports each one. It only reads the file, never mounts it and needs no root.

```text
$ oppacrypt-cli verify ~/vaults/keys.vc
Vault password:
Primary header: OK
Backup header:  OK
Vault OK: 268173312-byte data area, AES-256-XTS, PBKDF2-SHA512.
```

### `passwd`

Changes the vault password (and optionally its PIM) in place. It decrypts a usable header with the current password to recover the master key, then re-encrypts both the backup and primary headers with fresh 64-byte random salts under the new password and verifies both. The data area is untouched, and no root is needed. Refuses to run while the vault is open.

| Option | Meaning |
|---|---|
| `--pim` | The current PIM, if the vault uses one. |
| `--new-pim` | New PIM (`0` for the default 500,000 iterations). If omitted, the current PIM is kept. |
| `--dry-run` | Verify the current password and report what would be re-encrypted, writing nothing. |

With `--password-fd N`, supply two lines (`old_password\nnew_password\n`).

### `header-restore`

Repairs a damaged primary or backup header in place from the intact one, using a fresh 64-byte random salt, and verifies both headers afterwards. Needs no root and refuses to run while the vault is open.

| Option | Meaning |
|---|---|
| `--pim` | The vault's PIM, if any. |
| `--dry-run` | Check both headers and report which one would be restored, writing nothing. |

### `info`

Shows what can be known without the password: file size, data area, the offset of the backup header and whether the vault is open. A vault is indistinguishable from random data without its password, so `info` can only say that the size fits, not that the file is a vault.

---

## 🔑 Passwords, sudo and scripts

- By default the password is asked on the terminal with echo off.
- There is no `--password` option and no environment variable. A password on a command line would be visible in the process list and in shell history.
- For scripts, `--password-fd N` reads the password from an open file descriptor. A trailing newline is ignored.

Without `sudo`, any descriptor works:

```bash
oppacrypt-cli verify vault.vc --password-fd 3 3< <(pass show oppacrypt)
```

**Under `sudo`, use descriptor `0`.** `sudo` closes every descriptor above `2` before it starts the program, so descriptor `3` never arrives:

```bash
pass show oppacrypt | sudo oppacrypt-cli open ~/vaults/keys.vc --password-fd 0
```

oppacrypt-cli refuses a descriptor that the caller did not really pass, and says so. This check exists because of a bug found during development: with the descriptor closed by `sudo`, the same number was reused by a file the Go runtime opens for itself, and a vault was created with that file's contents as its password.

With `--password-fd`, `create` cannot ask twice. Run `oppacrypt-cli verify` afterwards with the password typed by hand if you want to be sure of it.

---

## 🔢 Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. `status --quiet`: the vault is closed. |
| `1` | General error. |
| `2` | Usage error. |
| `3` | Wrong password or PIM, or not a VeraCrypt volume of the supported profile. |
| `4` | Busy: the vault is open, or the mountpoint is in use. `status <vault>`: the vault is open. |
| `5` | The password is right but the volume is outside the supported profile. |
| `6` | `verify` only: one of the two headers is damaged, the other is good. |

---

## 🛟 Opening a vault without oppacrypt-cli

This is the escape hatch. Nothing below needs oppacrypt-cli.

### VeraCrypt (Linux, Windows, macOS)

In the graphical program: **Select File**, choose the vault, **Mount**, type the password. If you created the vault with a PIM, tick **Use PIM**.

On the command line:

```bash
veracrypt --text ~/vaults/keys.vc /mnt/keys     # mount
veracrypt --text -d ~/vaults/keys.vc            # dismount
```

Only `exFAT` vaults are readable on Windows and macOS.

### `cryptsetup` (Linux)

```bash
sudo cryptsetup open --type tcrypt --veracrypt ~/vaults/keys.vc keys
sudo mount /dev/mapper/keys /mnt/keys
# ...
sudo umount /mnt/keys
sudo cryptsetup close keys
```

Add `--veracrypt-pim N` if the vault has a PIM. To print the header fields:

```bash
sudo cryptsetup tcryptDump --veracrypt ~/vaults/keys.vc
```

---

## ☁️ Backups and restore

A vault is one file, so a backup is a copy of that file. Three rules:

1. **Copy only a closed vault.** A vault that is open may be half-written. Guard every backup with `oppacrypt-cli status --quiet`.
2. **Keep a checksum next to each copy.** The encryption keeps the contents secret but does not detect tampering or bit rot (see the next section). A SHA-256 recorded at backup time does.
3. **The whole file is re-uploaded whenever it changes.** There are no partial updates. This is the reason to keep the vault small.

A minimal backup with `rclone`:

```bash
#!/usr/bin/env bash
set -euo pipefail
VAULT="$HOME/vaults/keys.vc"
DEST="remote:backups/keys/$(date +%F)"

rc=0; oppacrypt-cli status --quiet "$VAULT" || rc=$?
if [ "$rc" -ne 0 ]; then echo "vault is open or status failed (exit $rc)" >&2; exit 1; fi

STAGE="$(mktemp -d "$(dirname "$VAULT")/.backup.XXXXXX")"
trap 'rm -rf -- "$STAGE"' EXIT
ln "$VAULT" "$STAGE/keys.vc"                       # hard link, no extra space
( cd "$STAGE" && sha256sum keys.vc > keys.vc.sha256 )

rclone copy "$STAGE" "$DEST"
rclone check --download "$STAGE" "$DEST"           # compare content, not just size
```

The vault file changes only when you write to it while it is open, so a backup job can compare checksums and skip the upload when nothing changed.

### Restore

```bash
rclone copy remote:backups/keys/2026-11-16 ./restore
cd restore
sha256sum -c keys.vc.sha256     # the copy is intact
oppacrypt-cli verify keys.vc        # the password still opens it
sudo oppacrypt-cli open keys.vc
```

Do a restore test on a second machine before you rely on a vault as the only copy of anything.

### Growing a vault

A vault is a fixed-size file by design and is never resized in place. To move to a larger vault, create a new one, open both, and copy the files over (the old vault stays intact until you verify the new one):

```bash
sudo oppacrypt-cli create ~/vaults/keys-512m.vc --size 512M
sudo oppacrypt-cli open ~/vaults/keys.vc
sudo oppacrypt-cli open ~/vaults/keys-512m.vc
cp -a ~/Oppacrypt/keys/. ~/Oppacrypt/keys-512m/
sudo oppacrypt-cli close keys
sudo oppacrypt-cli close keys-512m
```

---

## 📦 Releases and verification

Releases are tag-driven (`vX.Y.Z`) and built by `.github/workflows/release.yml`: a gate job runs every check (gofmt, golangci-lint, `go vet`, `go test -race`, `govulncheck` with zero findings, tag == version, a reproducible `make dist`, and the black-box E2E suite against the built binary) **before** the publish job creates the release with:

- `oppacrypt-cli-linux-amd64` and `oppacrypt-cli-linux-arm64` (static, `CGO_ENABLED=0`, `-trimpath`),
- one CycloneDX SBOM per binary (`oppacrypt-cli-linux-<arch>-sbom.cdx.json`),
- `SHA256SUMS` over the binaries and SBOMs,
- a GitHub artifact attestation (build provenance) on every asset — verify with `gh attestation verify <asset> --repo hexawulf/oppacrypt-cli`.

After the publish job, a read-only `verify-install` job installs the new release on a clean runner through `install.sh`, with the checksum and the attestation check, and confirms the installed binary reports the tag. The CI workflow shellchecks `install.sh` on every pull request and dry-runs it against the live latest release.

Release notes are the matching section of [CHANGELOG.md](../CHANGELOG.md). To verify a download by hand:

```bash
sha256sum -c SHA256SUMS --ignore-missing        # checksums
gh attestation verify oppacrypt-cli-linux-arm64 --repo hexawulf/oppacrypt-cli   # provenance
OPPACRYPT_BIN=./oppacrypt-cli-linux-arm64 go test -run TestE2E ./cmd/oppacrypt-cli   # E2E against the released binary
```

---

## 🛡️ Security model and limits

### What a vault protects against

- Someone who obtains the vault file (a cloud provider, a stolen disk or backup) and does not know the password. They see random-looking bytes and cannot tell how much of the vault is used.

### What it does not protect against

- **A compromised machine while the vault is open.** Any process running as you or as root can read the mounted files. Root can also read the key from the kernel.
- **A weak password.** Key derivation slows guessing down; it does not save a short or reused password. Use a long passphrase.
- **Tampering.** XTS encryption has no integrity check. Someone who can modify the file can corrupt data without being detected by the format itself. Keep checksums outside the vault, as in the backup section.
- **Loss of the password.** There is no recovery key and no back door.
- **Leaks outside the vault.** Files you copy out, editor swap files, shell history and the like are not covered.

### Things to know

- The mapping key sits in kernel memory while a vault is open, as with any `dm-crypt` device. `close` removes it; so does a reboot.
- oppacrypt-cli locks its memory (`mlockall`) where permitted, clears key buffers after use and passes the key to `dmsetup` on standard input, never as an argument. Go's garbage collector can still leave copies in process memory until the process exits, which is a moment later. This is best effort, not a guarantee.
- The vault file is created with mode `600`. The state files under `/run/oppacrypt/` hold paths and device names, no secrets.
- A Raspberry Pi 4 has no hardware AES; a Pi 5 does. For a key vault of a few hundred megabytes the difference does not matter.
- No independent human has audited the code. An automated security audit is published in [docs/security/](security/); read it, [SPEC.md](../SPEC.md) and the source before you trust oppacrypt-cli with something important.

---

## 🩺 Troubleshooting

**"wrong password or PIM, or not a VeraCrypt volume of the supported profile"**
The three cases cannot be told apart; that is a property of the format. Check the keyboard layout, check whether the vault was created with a PIM, and try `oppacrypt-cli verify`. A volume that uses another cipher or hash opens only in VeraCrypt.

**"open needs root; run it with sudo"**
Mapping and mounting are privileged operations.

**"file descriptor 3 was not passed to oppacrypt-cli"**
You used `--password-fd 3` under `sudo`. Use `--password-fd 0` and feed the password on standard input.

**"… is already open (/dev/loopN)"**
The file is attached to a loop device. `oppacrypt-cli status <vault>` shows whether oppacrypt-cli or another tool opened it.

**`close` says the mountpoint is in use**
Find what holds it with `sudo lsof +f -- ~/Oppacrypt/<name>` or `fuser -vm ~/Oppacrypt/<name>`. A shell that has `cd`'d into the directory counts.

**"the password is right but the vault holds no filesystem"**
The vault was created with `--fs none`. Format it through VeraCrypt or `cryptsetup` plus `mkfs`, or create a new vault with a filesystem.

**"one header is good and one is not"**
The vault still opens. Close it if open and run `oppacrypt-cli header-restore ~/vaults/keys.vc` to repair the damaged header from the intact one.

**After a reboot or power cut**
Mappings and state files do not survive a reboot; the vault is simply closed. Run `oppacrypt-cli verify` and open it again. If the power went while you were writing, the filesystem inside may need a check, as with any disk.

**A mapping is left behind after a crash**
```bash
sudo dmsetup ls | grep oppacrypt
sudo umount ~/Oppacrypt/<name>             # if still mounted
sudo dmsetup remove --retry oppacrypt-<name>
sudo losetup -j ~/vaults/keys.vc           # shows the loop device
sudo losetup -d /dev/loopN
sudo rm /run/oppacrypt/<name>.json
```

---

## 🧪 Testing

```bash
make test       # unit tests
make interop    # root-only tests against VeraCrypt and cryptsetup
```

The black-box E2E suite runs the compiled binary rootless (it also runs in CI):

```bash
go test -run TestE2E -v ./cmd/oppacrypt-cli                                    # against a fresh build
OPPACRYPT_BIN=./dist/oppacrypt-cli-linux-arm64 go test -run TestE2E ./cmd/oppacrypt-cli   # against a release binary
```

`TestInstallScript` (in `go test ./...`) runs `install.sh` under every POSIX shell on the host against a `file://` release mirror: install, upgrade, a wrong checksum, a binary that reports the wrong version, a missing release, a dry run and bad input. Nothing in it touches the network or the real `/usr/local/bin`.

```bash
go test -run TestInstallScript -v .
shellcheck -s sh install.sh
```

The unit tests include a known-answer test: `testdata/ref-aes-sha512.vc` is a `4 MiB` volume created by VeraCrypt 1.26.31 with the published throwaway password `ironykeys-test-vector`. oppacrypt-cli must parse its headers and decrypt a known text pattern from its data area.

The interop tests need the `veracrypt` command-line program and `cryptsetup`. They check, for `exFAT` and `ext4`, with and without a PIM:

- oppacrypt-cli creates and formats a vault; VeraCrypt mounts it and reads and writes files; oppacrypt-cli reads them back.
- VeraCrypt creates and formats a vault; oppacrypt-cli opens it.
- `cryptsetup` reports the same header fields and filesystem.
- Failure cases: a second open, a busy mountpoint on close, a destroyed primary header, a read-only open, an unformatted vault, a non-empty mountpoint.

---

## 📂 Project layout

```text
cmd/oppacrypt-cli/    command-line entry point
internal/kdf/         PBKDF2-SHA512 and PIM handling
internal/header/      the 512-byte header: parse, build, encrypt, decrypt
internal/volume/      file layout, create, verify, open
internal/session/     loop device, dm-crypt mapping, mkfs, mount, state
internal/interop/     root-only tests against VeraCrypt and cryptsetup
testdata/             reference volume made by VeraCrypt
tools/                the Python script used to confirm the format
install.sh            the curl | sh installer
SPEC.md               format, commands, test plan, milestones
```
