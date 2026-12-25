<p align="center">
  <img src="docs/assets/oppacrypt.png" width="180" alt="Oppacrypt avatar: a teal robot helmet with a glowing visor and a padlock">
</p>

# 🔐 oppacrypt-cli

[![CI](https://github.com/hexawulf/oppacrypt-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/hexawulf/oppacrypt-cli/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hexawulf/oppacrypt-cli?color=0f766e)](https://github.com/hexawulf/oppacrypt-cli/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-0f766e)](LICENSE)

**Your secrets in one fixed-size encrypted file.** oppacrypt-cli is a small Linux CLI that writes standard
VeraCrypt volumes. VeraCrypt and `cryptsetup` can always open your vault, with or without oppacrypt-cli.

> *Formerly IronyKeys (up to v0.4.0). Same vault format, new name: [how to move over](docs/GUIDE.md#coming-from-ironykeys).*

```text
$ sudo oppacrypt-cli create ~/vaults/keys.vc
Created /home/you/vaults/keys.vc: 268435456 bytes, usable data area 268173312 bytes. Both headers verified.

$ sudo oppacrypt-cli open ~/vaults/keys.vc
Opened keys at /home/you/Oppacrypt/keys (exfat, read-write). Close it with: sudo oppacrypt-cli close keys

$ sudo oppacrypt-cli close keys
Closed keys (/home/you/vaults/keys.vc).
```

## 📥 Install

```bash
curl -fsSL https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh | sh
```

The script downloads the latest release for your CPU (`amd64` or `arm64`), checks it against the
release's `SHA256SUMS` and installs it to `/usr/local/bin/oppacrypt-cli`, owned by root. It runs as you and
uses `sudo` only for the final copy. Run the same line again to upgrade.

| Variant | Command |
|---|---|
| See the plan, change nothing | `curl -fsSL …/install.sh \| sh -s -- --dry-run` |
| A specific version | `curl -fsSL …/install.sh \| sh -s -- --version 0.6.2` |
| Also check the build attestation (needs `gh`) | `curl -fsSL …/install.sh \| OPPACRYPT_VERIFY_ATTESTATION=1 sh` |
| Read it before you run it | `curl -fsSLO …/install.sh && less install.sh && sh install.sh` |

`…` is `https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main`. You need Linux with `dm-crypt` and loop
devices, plus `mkfs.exfat` or `mkfs.ext4`; the installer warns if a tool is missing. Manual download, all
options, upgrade and uninstall are in the [guide](docs/GUIDE.md#-install).

## ✨ Why

- 📦 **One file, fixed size.** It never grows or shrinks and does not show how full it is. Back it up like any other file.
- 🤝 **No lock-in.** Standard VeraCrypt format: it opens in VeraCrypt on Linux, Windows and macOS, and in `cryptsetup`.
- ⚡ **Small.** About 1,900 lines of Go and one static binary. The kernel's `dm-crypt` encrypts the data.
- 🛡️ **Careful.** No password flags or environment variables, memory locked and wiped, the key goes to `dmsetup` on stdin, and nothing is left mapped when an `open` fails.

| Profile | |
|---|---|
| Cipher | AES-256-XTS |
| Key derivation | PBKDF2-HMAC-SHA512, 500,000 iterations (or a PIM) |
| Filesystem inside | exFAT (default) or ext4 |
| Not supported | hidden volumes, keyfiles, cascades, system encryption, TrueCrypt |

## 🚀 Quick start

```bash
mkdir -m 700 -p ~/vaults
sudo oppacrypt-cli create ~/vaults/keys.vc        # 256 MiB, exFAT, owned by you
sudo oppacrypt-cli open ~/vaults/keys.vc          # mounted at ~/Oppacrypt/keys
cp ~/.ssh/id_ed25519 ~/Oppacrypt/keys/
sudo oppacrypt-cli close keys
oppacrypt-cli verify ~/vaults/keys.vc             # check the password, never mounts
```

> ⚠️ **Write the password down before you start.** There is no recovery key and no back door.

| Command | Does | Root |
|---|---|---|
| `create` | write a new vault (never overwrites) | to format |
| `open` / `close` | map and mount / unmount and lock | yes |
| `status` | list open vaults; `--quiet` exits 4 if open | no |
| `verify` | test the password on both headers | no |
| `passwd` | change the password or PIM in place | no |
| `header-restore` | repair a damaged header from the good copy | no |
| `info` | what is knowable without the password | no |

## 🧪 Try it without root

An unformatted vault needs no root, so you can test the format before you install anything system-wide:

```bash
curl -fsSL https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh | sh -s -- --dir "$HOME/.local/bin"
oppacrypt-cli create /tmp/demo.vc --size 4M --fs none --password-fd 0 <<< "throwaway-demo-password"
oppacrypt-cli verify /tmp/demo.vc --password-fd 0 <<< "throwaway-demo-password"
rm /tmp/demo.vc
```

For daily use, keep the default `/usr/local/bin`: you run oppacrypt-cli with `sudo`, and a directory you can
write to lets any program running as you swap the binary that root runs.

## 🛟 Without oppacrypt-cli

```bash
sudo cryptsetup open --type tcrypt --veracrypt ~/vaults/keys.vc keys
sudo mount /dev/mapper/keys /mnt/keys
```

Or open it in the VeraCrypt app: **Select File → Mount**.

## 📚 More

- [Guide](docs/GUIDE.md): install options, every command and flag, passwords under `sudo`, exit codes, backups, security model, troubleshooting, testing
- [SPEC.md](SPEC.md): byte layout and design
- [Security audit](docs/security/SECURITY_AUDIT_2026-12-04.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG](CHANGELOG.md)

Every release ships static `amd64` and `arm64` binaries, a CycloneDX SBOM for each, `SHA256SUMS` and a
GitHub build attestation. Releases are built from signed tags, only after the tests and a `govulncheck`
scan pass. A final release job installs each published release through `install.sh`.

XTS encryption keeps the contents secret but does not detect tampering, so keep a checksum next to every backup.
No independent human has audited this code. Keep a second copy of anything you cannot afford to lose.

---

MIT licence. oppacrypt-cli is independent: it is not affiliated with VeraCrypt or IDRIX, and it contains no VeraCrypt or TrueCrypt code.

**oppacrypt-cli `0.6.2`** · Erling Wulf Weinreich (0xWulf) · dev@0xwulf.dev · [releases](https://github.com/hexawulf/oppacrypt-cli/releases)
