#!/bin/sh
# install.sh - install the oppacrypt-cli binary from a GitHub release.
#
# Author:        0xWulf (dev@0xwulf.dev)
# Project:       https://github.com/hexawulf/oppacrypt-cli
# Description:   Downloads the release binary for this CPU, verifies it against
#                the release's SHA256SUMS (always), a checksum that you pass
#                in and its GitHub build attestation (opt-in; the polkit
#                policy needs one of the two), and installs it root-owned
#                into /usr/local/bin. Downloads run as you; only the final
#                copy uses sudo.
# Date modified: 2026-12-30
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/hexawulf/oppacrypt-cli/main/install.sh | sh -s -- --dry-run
#
# Options:
#   --version X.Y.Z   install this release instead of the latest   (env OPPACRYPT_VERSION)
#   --dir DIR         install into DIR, default /usr/local/bin      (env OPPACRYPT_INSTALL_DIR)
#   --sha256-amd64 HEX, --sha256-arm64 HEX
#                     the SHA-256 that the binary for this CPU must have. Needs
#                     --version. Pass both, and one command fits both CPUs.
#   --dry-run         show what would happen; download and install nothing
#   -h, --help        show this help
#
# Environment:
#   OPPACRYPT_VERIFY_ATTESTATION=1   also require `gh attestation verify` to pass
#   OPPACRYPT_POLKIT=1               also install the polkit policy to /usr/local/share/polkit-1/actions/
#                                    (needs --sha256-* or OPPACRYPT_VERIFY_ATTESTATION=1)
#   NO_COLOR=1                       plain output
#
# POSIX sh on purpose (dash, busybox ash, bash, zsh). Everything runs inside
# main(), called on the last line, so a truncated download never executes.

set -eu

REPO="hexawulf/oppacrypt-cli"
DEFAULT_BASE="https://github.com/${REPO}/releases"
DEFAULT_DIR="/usr/local/bin"
POLKIT_DIR="/usr/local/share/polkit-1/actions"
POLKIT_FILE="dev.0xwulf.oppacrypt.policy"

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
	C_OK="$(printf '\033[32m')"
	C_WARN="$(printf '\033[33m')"
	C_ERR="$(printf '\033[31m')"
	C_DIM="$(printf '\033[2m')"
	C_OFF="$(printf '\033[0m')"
else
	C_OK=""
	C_WARN=""
	C_ERR=""
	C_DIM=""
	C_OFF=""
fi

say() { printf '%s\n' "$*"; }
info() { printf '%s==>%s %s\n' "$C_DIM" "$C_OFF" "$*"; }
ok() { printf '%s✓%s %s\n' "$C_OK" "$C_OFF" "$*"; }
warn() { printf '%swarning:%s %s\n' "$C_WARN" "$C_OFF" "$*" >&2; }
die() {
	printf '%serror:%s %s\n' "$C_ERR" "$C_OFF" "$*" >&2
	exit 1
}

usage() {
	cat <<EOF
install.sh - install oppacrypt-cli from a GitHub release

Usage: curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | sh -s -- [options]

Options:
  --version X.Y.Z   install this release instead of the latest   (env OPPACRYPT_VERSION)
  --dir DIR         install into DIR, default ${DEFAULT_DIR}      (env OPPACRYPT_INSTALL_DIR)
  --sha256-amd64 HEX, --sha256-arm64 HEX
                    the SHA-256 that the binary for this CPU must have. Needs
                    --version. Pass both, and one command fits both CPUs.
  --dry-run         show what would happen; download and install nothing
  -h, --help        show this help

Environment:
  OPPACRYPT_VERIFY_ATTESTATION=1   also require 'gh attestation verify' to pass
  OPPACRYPT_POLKIT=1               also install the polkit policy (requires default ${DEFAULT_DIR},
                                   and --sha256-* or OPPACRYPT_VERIFY_ATTESTATION=1)
  NO_COLOR=1                       plain output

The binary is installed root-owned. If you are not root, the final copy
runs through sudo; the download and the checks run as you.

More: https://github.com/${REPO}#-install
EOF
}

have() { command -v "$1" >/dev/null 2>&1; }

# polkit only watches policy directories that existed when it started. The one
# under /usr/local is usually new, so polkit has to be told.
policy_known() { pkaction --action-id dev.0xwulf.oppacrypt.open >/dev/null 2>&1; }
activate_policy() {
	have pkaction || return 0
	! policy_known || return 0
	$polkit_sudo systemctl reload polkit 2>/dev/null ||
		$polkit_sudo systemctl try-restart polkit 2>/dev/null || true
	if policy_known; then
		ok "polkit knows the policy"
	else
		warn "polkit does not know the policy yet. Restart it: sudo systemctl restart polkit"
	fi
}

# fetch URL DEST: download with curl, else wget. HTTPS only, unless a test or
# mirror set OPPACRYPT_BASE_URL (then file:// is allowed too, for offline tests).
fetch() {
	if have curl; then
		proto="=https"
		[ -n "${OPPACRYPT_BASE_URL:-}" ] && proto="=https,file"
		curl -fsSL --proto "$proto" --tlsv1.2 --retry 3 -o "$2" "$1"
	elif have wget; then
		case "$1" in
		https://*) wget -q -O "$2" "$1" ;;
		*) die "wget can only fetch https:// URLs; install curl for ${1%%:*}://" ;;
		esac
	else
		die "need curl or wget"
	fi
}

# latest_version: follow GitHub's /releases/latest redirect (no API token, no rate limit).
latest_version() {
	if have curl; then
		url="$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "${DEFAULT_BASE}/latest")"
	else
		url="$(wget -q -S --spider "${DEFAULT_BASE}/latest" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r')"
	fi
	v="${url##*/tag/v}"
	[ "$v" != "$url" ] || die "could not resolve the latest release from ${DEFAULT_BASE}/latest"
	printf '%s' "$v"
}

sha256_of() {
	if have sha256sum; then
		sha256sum "$1" | awk '{print $1}'
	elif have shasum; then
		shasum -a 256 "$1" | awk '{print $1}'
	elif have openssl; then
		openssl dgst -sha256 "$1" | awk '{print $NF}'
	else
		die "need sha256sum, shasum or openssl to verify the download"
	fi
}

# detect_arch: oppacrypt-cli needs the Linux kernel's dm-crypt, so Linux only.
detect_arch() {
	os="$(uname -s)"
	[ "$os" = Linux ] || die "oppacrypt-cli runs on Linux only (it uses the kernel's dm-crypt); this is $os. To open a vault elsewhere, use VeraCrypt."
	arch="$(uname -m)"
	case "$arch" in
	x86_64 | amd64) printf 'amd64' ;;
	aarch64 | arm64) printf 'arm64' ;;
	*) die "no release build for CPU $arch (amd64 and arm64 only); build from source: https://github.com/${REPO}/blob/main/docs/GUIDE.md" ;;
	esac
}

# find_tool NAME: on the PATH or in an sbin directory (sudo's PATH has those,
# a user's PATH may not).
find_tool() {
	have "$1" && return 0
	for d in /usr/sbin /sbin /usr/local/sbin; do
		[ -x "$d/$1" ] && return 0
	done
	return 1
}

# root_only DIR: true if DIR and every parent belong to root and nobody else
# can write to them.
root_only() {
	p="$1"
	while :; do
		# shellcheck disable=SC2012 # one directory, and stat(1) is not POSIX
		meta="$(ls -ldn "$p" 2>/dev/null | awk '{ print $1, $3 }')"
		[ "${meta#* }" = 0 ] || return 1
		case "${meta%% *}" in
		?????w* | ????????w*) return 1 ;;
		esac
		[ "$p" != / ] || return 0
		p="$(dirname "$p")"
	done
}

# checksum_arg OPTION VALUE: print VALUE in lower case if it is a SHA-256.
checksum_arg() {
	sum="$(printf '%s' "$2" | tr 'A-F' 'a-f')"
	case "$sum" in
	*[!0-9a-f]* | "") die "$1 needs a SHA-256 (64 hex digits), got '$2'" ;;
	esac
	[ "${#sum}" = 64 ] || die "$1 needs a SHA-256 (64 hex digits), got '$2'"
	printf '%s' "$sum"
}

check_runtime_tools() {
	missing=""
	for t in losetup dmsetup blkid mount umount; do
		find_tool "$t" || missing="$missing $t"
	done
	if ! find_tool mkfs.exfat && ! find_tool mkfs.ext4; then
		missing="$missing mkfs.exfat|mkfs.ext4"
	fi
	if [ -n "$missing" ]; then
		warn "open/create need these tools, not found:${missing}"
		warn "on Debian/Ubuntu: sudo apt install dmsetup exfatprogs e2fsprogs util-linux"
	fi
}

main() {
	version="${OPPACRYPT_VERSION:-}"
	dir="${OPPACRYPT_INSTALL_DIR:-}"
	dry_run=0
	pin_amd64=""
	pin_arm64=""
	while [ $# -gt 0 ]; do
		case "$1" in
		--version)
			[ $# -ge 2 ] || die "--version needs a value"
			version="$2"
			shift 2
			;;
		--version=*)
			version="${1#*=}"
			shift
			;;
		--dir)
			[ $# -ge 2 ] || die "--dir needs a value"
			dir="$2"
			shift 2
			;;
		--dir=*)
			dir="${1#*=}"
			shift
			;;
		--sha256-amd64 | --sha256-arm64)
			[ $# -ge 2 ] || die "$1 needs a value"
			pin="$(checksum_arg "$1" "$2")" || exit 1
			case "$1" in
			*-amd64) pin_amd64="$pin" ;;
			*) pin_arm64="$pin" ;;
			esac
			shift 2
			;;
		--sha256-amd64=* | --sha256-arm64=*)
			pin="$(checksum_arg "${1%%=*}" "${1#*=}")" || exit 1
			case "$1" in
			*-amd64=*) pin_amd64="$pin" ;;
			*) pin_arm64="$pin" ;;
			esac
			shift
			;;
		--dry-run)
			dry_run=1
			shift
			;;
		-h | --help)
			usage
			exit 0
			;;
		*) die "unknown option: $1 (try --help)" ;;
		esac
	done

	arch="$(detect_arch)"
	pin="$pin_amd64"
	[ "$arch" = amd64 ] || pin="$pin_arm64"
	if [ -n "$pin_amd64$pin_arm64" ]; then
		[ -n "$pin" ] || die "no --sha256-${arch} given, and this computer needs the ${arch} binary"
		[ -n "$version" ] || die "--sha256-${arch} needs --version: a checksum fits one release only"
	fi
	base="${OPPACRYPT_BASE_URL:-$DEFAULT_BASE/download}"

	if [ -z "$version" ]; then
		[ -z "${OPPACRYPT_BASE_URL:-}" ] || die "OPPACRYPT_BASE_URL needs --version"
		info "Resolving the latest release"
		version="$(latest_version)"
	fi
	version="${version#v}"
	case "$version" in
	*[!0-9.]* | .* | *. | *..* | "") die "invalid version: $version" ;;
	esac
	[ "$(printf '%s' "$version" | tr -cd '.' | wc -c | tr -d ' ')" = 2 ] || die "invalid version: $version (want X.Y.Z)"

	[ -n "$dir" ] || dir="$DEFAULT_DIR"
	case "$dir" in
	/*) ;;
	*) die "--dir must be an absolute path: $dir" ;;
	esac
	dir="${dir%/}"
	[ -n "$dir" ] || die "--dir / is not allowed"

	install_polkit="${OPPACRYPT_POLKIT:-0}"
	if [ "$install_polkit" = 1 ] && [ "$dir" != "$DEFAULT_DIR" ]; then
		die "OPPACRYPT_POLKIT=1 requires --dir ${DEFAULT_DIR} (the policy hardcodes ${DEFAULT_DIR}/oppacrypt-cli; got ${dir})"
	fi

	# SHA256SUMS comes from the same release as the binary: whoever can replace
	# one can replace the other. That is not enough for a program that polkit
	# runs as root, so its checksum has to come from somewhere else.
	if [ "$install_polkit" = 1 ] && [ -z "$pin" ] && [ "${OPPACRYPT_VERIFY_ATTESTATION:-0}" != 1 ]; then
		die "OPPACRYPT_POLKIT=1 needs proof from outside the release that the binary is genuine. Pass --version X.Y.Z with --sha256-${arch} HEX, or set OPPACRYPT_VERIFY_ATTESTATION=1 (needs the GitHub CLI, gh)"
	fi

	# Tests only: install below this directory instead of /.
	root="${OPPACRYPT_ROOT:-}"
	root="${root%/}"
	target_dir="${root}${dir}"
	target_polkit_dir="${root}${POLKIT_DIR}"

	asset="oppacrypt-cli-linux-${arch}"
	url="${base}/v${version}/${asset}"
	sums_url="${base}/v${version}/SHA256SUMS"

	# Root is needed only to write into the install directory.
	parent="$target_dir"
	while [ ! -d "$parent" ]; do parent="$(dirname "$parent")"; done
	sudo=""
	if [ "$(id -u)" != 0 ] && [ ! -w "$parent" ]; then
		have sudo || die "${dir} needs root and sudo is not installed; run as root or pass --dir"
		sudo="sudo"
	fi

	polkit_sudo=""
	if [ "$install_polkit" = 1 ]; then
		# The policy lets an active session run "oppacrypt-cli close" as root
		# without a password. Whoever can replace the binary would be root.
		if [ -z "$root" ] && ! root_only "$parent"; then
			die "OPPACRYPT_POLKIT=1 refused: ${parent} or a directory above it can be changed by someone other than root, who could then replace a program that polkit runs as root without a password. Fix it first, e.g.: sudo chown root:root ${parent} && sudo chmod 755 ${parent}"
		fi
		pparent="$target_polkit_dir"
		while [ ! -d "$pparent" ]; do pparent="$(dirname "$pparent")"; done
		if [ "$(id -u)" != 0 ] && [ ! -w "$pparent" ]; then
			have sudo || die "${POLKIT_DIR} needs root and sudo is not installed"
			polkit_sudo="sudo"
		fi
	fi

	info "oppacrypt-cli v${version} for linux-${arch}"
	info "Binary:      ${url}"
	info "Install to:  ${dir}/oppacrypt-cli${sudo:+ (via sudo)}"
	if [ "$install_polkit" = 1 ]; then
		info "Polkit:      ${POLKIT_DIR}/${POLKIT_FILE}${polkit_sudo:+ (via sudo)}"
	fi
	if [ "$dry_run" = 1 ]; then
		ok "Dry run: nothing downloaded or installed"
		exit 0
	fi

	tmp="$(mktemp -d 2>/dev/null || mktemp -d -t oppacrypt)"
	trap 'rm -rf "$tmp"' EXIT INT TERM HUP

	fetch "$url" "$tmp/$asset" || die "download failed: $url"
	fetch "$sums_url" "$tmp/SHA256SUMS" || die "download failed: $sums_url"

	want="$(awk -v f="$asset" '$2 == f || $2 == "*" f {print $1}' "$tmp/SHA256SUMS")"
	[ -n "$want" ] || die "${asset} is not listed in SHA256SUMS"
	got="$(sha256_of "$tmp/$asset")"
	[ "$got" = "$want" ] || die "checksum mismatch for ${asset} (got ${got}, want ${want})"
	ok "SHA-256 verified"
	if [ -n "$pin" ]; then
		[ "$got" = "$pin" ] || die "${asset} is not the expected binary (got ${got}, --sha256-${arch} wants ${pin})"
		ok "SHA-256 matches --sha256-${arch}"
	fi

	if [ "${OPPACRYPT_VERIFY_ATTESTATION:-0}" = 1 ]; then
		have gh || die "OPPACRYPT_VERIFY_ATTESTATION=1 needs the GitHub CLI (gh)"
		gh attestation verify "$tmp/$asset" --repo "$REPO" >/dev/null ||
			die "GitHub build attestation did not verify"
		ok "Build attestation verified"
	fi

	chmod 0755 "$tmp/$asset"
	reported="$("$tmp/$asset" version 2>/dev/null | head -n 1 || true)"
	[ "$reported" = "oppacrypt-cli ${version}" ] ||
		die "the downloaded binary reports '${reported}', expected 'oppacrypt-cli ${version}'"

	if [ "$install_polkit" = 1 ]; then
		"$tmp/$asset" polkit-policy >"$tmp/$POLKIT_FILE" 2>/dev/null ||
			die "the downloaded binary does not support 'polkit-policy' (requires v0.6.0 or newer)"
		[ -s "$tmp/$POLKIT_FILE" ] || die "polkit-policy produced empty output"
	fi

	old=""
	if [ -x "$target_dir/oppacrypt-cli" ]; then
		old="$("$target_dir/oppacrypt-cli" version 2>/dev/null | head -n 1 | awk '{print $2}' || true)"
	fi

	[ -z "$sudo" ] || info "Installing into ${dir} needs root: running sudo"
	$sudo mkdir -p "$target_dir" || die "cannot create ${target_dir}"
	# Same-directory temp file + rename: a running oppacrypt-cli is never half-replaced.
	$sudo install -m 0755 "$tmp/$asset" "$target_dir/.oppacrypt-cli.tmp.$$" || die "cannot write to ${target_dir}"
	$sudo mv -f "$target_dir/.oppacrypt-cli.tmp.$$" "$target_dir/oppacrypt-cli" || {
		$sudo rm -f "$target_dir/.oppacrypt-cli.tmp.$$"
		die "cannot replace ${target_dir}/oppacrypt-cli"
	}

	if [ -n "$old" ] && [ "$old" != "$version" ]; then
		ok "Upgraded oppacrypt-cli ${old} -> ${version}: ${dir}/oppacrypt-cli"
	else
		ok "Installed oppacrypt-cli ${version}: ${dir}/oppacrypt-cli"
	fi

	if [ "$install_polkit" = 1 ]; then
		[ -z "$polkit_sudo" ] || info "Installing polkit policy into ${POLKIT_DIR} needs root: running sudo"
		$polkit_sudo mkdir -p "$target_polkit_dir" || die "cannot create ${target_polkit_dir}"
		if [ "$(id -u)" = 0 ] || [ -n "$polkit_sudo" ]; then
			$polkit_sudo install -o root -g root -m 0644 "$tmp/$POLKIT_FILE" "$target_polkit_dir/.${POLKIT_FILE}.tmp.$$" ||
				die "cannot write to ${target_polkit_dir}"
		else
			install -m 0644 "$tmp/$POLKIT_FILE" "$target_polkit_dir/.${POLKIT_FILE}.tmp.$$" ||
				die "cannot write to ${target_polkit_dir}"
		fi
		$polkit_sudo mv -f "$target_polkit_dir/.${POLKIT_FILE}.tmp.$$" "$target_polkit_dir/$POLKIT_FILE" || {
			$polkit_sudo rm -f "$target_polkit_dir/.${POLKIT_FILE}.tmp.$$"
			die "cannot replace ${target_polkit_dir}/${POLKIT_FILE}"
		}
		ok "Installed polkit policy: ${POLKIT_DIR}/${POLKIT_FILE}"
		[ -n "$root" ] || activate_policy
	fi

	# A binary that root runs must not be replaceable by an unprivileged user.
	if [ -z "$root" ] && [ "$(id -u)" != 0 ] && [ -w "$dir" ]; then
		warn "${dir} is writable by you, so any program running as you can replace a"
		if [ "$dir" = "$DEFAULT_DIR" ]; then
			warn "binary that you later run with sudo. Prefer a directory only root can write, e.g. --dir /usr/local/sbin."
		else
			warn "binary that you later run with sudo. Prefer the default ${DEFAULT_DIR}."
		fi
	fi
	case ":${PATH:-}:" in
	*":$dir:"*) ;;
	*) warn "${dir} is not on your PATH. Add it, e.g.: export PATH=\"${dir}:\$PATH\"" ;;
	esac
	case "$dir" in
	/usr/local/sbin | /usr/local/bin | /usr/sbin | /usr/bin | /sbin | /bin) ;;
	*) warn "sudo's secure_path may not include ${dir}; run it as: sudo ${dir}/oppacrypt-cli" ;;
	esac
	check_runtime_tools

	rm_prefix="sudo "
	[ -z "$root" ] && [ "$(id -u)" != 0 ] && [ -w "$dir" ] && rm_prefix=""
	say ""
	say "Try it:       oppacrypt-cli version"
	say "Quick start:  https://github.com/${REPO}#-quick-start"
	if [ "$install_polkit" = 1 ]; then
		say "Uninstall:    ${rm_prefix}rm ${dir}/oppacrypt-cli ${POLKIT_DIR}/${POLKIT_FILE}"
	else
		say "Uninstall:    ${rm_prefix}rm ${dir}/oppacrypt-cli"
	fi
}

main "$@"
