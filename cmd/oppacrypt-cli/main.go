// Command oppacrypt-cli creates and opens fixed-size encrypted vault files in
// the VeraCrypt format. See SPEC.md.
package main

import (
	"bytes"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/hexawulf/oppacrypt-cli/internal/header"
	"github.com/hexawulf/oppacrypt-cli/internal/kdf"
	"github.com/hexawulf/oppacrypt-cli/internal/session"
	"github.com/hexawulf/oppacrypt-cli/internal/volume"
)

var version = "0.6.1"

//go:embed dev.0xwulf.oppacrypt.policy
var embeddedPolkitPolicy []byte

// Exit codes, SPEC.md section 4.2.
const (
	exitOK          = 0
	exitError       = 1
	exitUsage       = 2
	exitNoMatch     = 3
	exitBusy        = 4
	exitProfile     = 5
	exitOneHeaderOK = 6
)

const usage = `Usage:
  oppacrypt-cli create         <vault> [--size 256M] [--fs exfat|ext4|none] [--pim N] [--dry-run]
  oppacrypt-cli open           <vault> [<mountpoint>] [--read-only] [--name NAME] [--pim N]
  oppacrypt-cli close          <vault|name>
  oppacrypt-cli status         [<vault|name>] [--quiet] | --json [<vault>...]
  oppacrypt-cli verify         <vault> [--pim N]
  oppacrypt-cli passwd         <vault> [--pim N] [--new-pim N] [--dry-run]
  oppacrypt-cli header-restore <vault> [--pim N] [--dry-run]
  oppacrypt-cli info           <vault>
  oppacrypt-cli polkit-policy
  oppacrypt-cli version

create          Write a new fixed-size vault and format it. Never overwrites a file.
open            Unlock a vault and mount it (default: ~/Oppacrypt/<name>).
close           Unmount and lock an open vault.
status          List open vaults, or say whether one is open.
                With --quiet: no output, exit 4 if open, 0 if closed.
verify          Check the password against both headers. Never mounts.
passwd          Change the vault password (or PIM) by re-encrypting both headers.
header-restore  Repair a damaged primary or backup header from the good one.
info            Show what is knowable without the password.
polkit-policy   Print the polkit policy XML for desktop pkexec integration.

create, open, verify, passwd and header-restore ask for the password on the
terminal, or read it with --password-fd N (passwd reads old\nnew\n). Under
sudo only descriptor 0 survives, so use --password-fd 0 there. Sizes take a
K, M or G suffix (powers of 1024). open, close and formatting need root:
run them with sudo.
`

func main() {
	_ = unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE)
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// holdSignals makes the run finish what it starts now. Dying between two steps
// would leave the decrypted device behind without a record, where status does
// not show it. The programs it starts inherit this, so Ctrl-C does not reach
// them either. Only for the last, short part of a run; it is not undone.
func holdSignals() {
	signal.Ignore(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
}

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errw, usage)
		return exitUsage
	}
	if os.Geteuid() == 0 {
		// The umask is the caller's. With 077 the state directory would be
		// unreadable, and status would not see the open vault.
		syscall.Umask(0o022)
		_, pkexecSet := os.LookupEnv("PKEXEC_UID")
		_, sudoSet := os.LookupEnv("SUDO_UID")
		if pkexecSet || sudoSet {
			own, err := invokingUserFn()
			if err != nil {
				fmt.Fprintln(errw, "oppacrypt-cli:", err)
				return exitError
			}
			if own.Mode == session.CallerPkexec {
				switch args[0] {
				case "open", "close", "create":
				default:
					fmt.Fprintf(errw, "oppacrypt-cli: %s is not allowed under pkexec\n", args[0])
					return exitError
				}
			}
		}
	}
	switch args[0] {
	case "create":
		return cmdCreate(args[1:], out, errw)
	case "verify":
		return cmdVerify(args[1:], out, errw)
	case "passwd":
		return cmdPasswd(args[1:], out, errw)
	case "header-restore":
		return cmdHeaderRestore(args[1:], out, errw)
	case "info":
		return cmdInfo(args[1:], out, errw)
	case "polkit-policy":
		return cmdPolkitPolicy(args[1:], out, errw)
	case "version", "--version":
		fmt.Fprintln(out, "oppacrypt-cli", version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		fmt.Fprintf(out, "oppacrypt-cli %s · Erling Wulf Weinreich (0xWulf) · dev@0xwulf.dev · release notes: github.com/hexawulf/oppacrypt-cli/releases\n", version)
		return exitOK
	case "open":
		return cmdOpen(args[1:], out, errw)
	case "close":
		return cmdClose(args[1:], out, errw)
	case "status":
		return cmdStatus(args[1:], out, errw)
	}
	fmt.Fprintf(errw, "oppacrypt-cli: unknown command %q\n\n%s", args[0], usage)
	return exitUsage
}

// parse lets flags appear before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func cmdPolkitPolicy(args []string, out, errw io.Writer) int {
	if len(args) != 0 {
		fmt.Fprint(errw, usage)
		return exitUsage
	}
	_, err := out.Write(embeddedPolkitPolicy)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	return exitOK
}

func cmdInfo(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	fs.SetOutput(errw)
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprint(errw, usage)
		return exitUsage
	}
	l, err := volume.Stat(pos[0])
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	fmt.Fprintf(out, "File:          %s\n", pos[0])
	fmt.Fprintf(out, "Size:          %d bytes (%.1f MiB)\n", l.Size, float64(l.Size)/(1<<20))
	fmt.Fprintf(out, "Data area:     %d bytes (%d sectors) at offset %d\n", l.DataSize, l.DataSectors, volume.DataOffset)
	fmt.Fprintf(out, "Backup header: offset %d\n", l.BackupOff)
	if loop, _ := session.LoopFor(pos[0]); loop != "" {
		fmt.Fprintf(out, "Open:          yes (%s)\n", loop)
	} else {
		fmt.Fprintln(out, "Open:          no")
	}
	fmt.Fprintln(out, "The size fits a vault. Whether this is one cannot be known without the password; run 'oppacrypt-cli verify'.")
	return exitOK
}

// parseSize reads a size such as 256M, 1G, 4096K or a plain byte count.
func parseSize(v string) (int64, error) {
	if v == "" {
		return 0, errors.New("empty size")
	}
	shift := 0
	switch v[len(v)-1] {
	case 'K', 'k':
		shift = 10
	case 'M', 'm':
		shift = 20
	case 'G', 'g':
		shift = 30
	}
	if shift != 0 {
		v = v[:len(v)-1]
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 || n > (1<<62)>>shift {
		return 0, fmt.Errorf("invalid size")
	}
	return n << shift, nil
}

func cmdCreate(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	fs.SetOutput(errw)
	sizeArg := fs.String("size", "256M", "vault size")
	fsType := fs.String("fs", "exfat", "filesystem: exfat, ext4 or none")
	pim := fs.Int("pim", 0, "PIM (0 = default)")
	dry := fs.Bool("dry-run", false, "check and report, write nothing")
	pwfd := fs.Int("password-fd", -1, "read the password from this file descriptor")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprint(errw, usage)
		return exitUsage
	}
	size, err := parseSize(*sizeArg)
	if err != nil {
		fmt.Fprintf(errw, "oppacrypt-cli: invalid --size %q\n", *sizeArg)
		return exitUsage
	}
	iters, err := kdf.Iterations(*pim)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitUsage
	}
	switch *fsType {
	case "exfat", "ext4", "none":
	default:
		fmt.Fprintf(errw, "oppacrypt-cli: invalid --fs %q\n", *fsType)
		return exitUsage
	}
	if os.Geteuid() == 0 {
		own, err := invokingUserFn()
		if err != nil {
			fmt.Fprintln(errw, "oppacrypt-cli:", err)
			return exitError
		}
		if own.Mode == session.CallerPkexec {
			return cmdCreatePkexec(pos[0], size, *fsType, *pim, iters, *dry, *pwfd, own, out, errw)
		}
	}
	l, err := volume.CheckCreate(pos[0], size)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	if *fsType != "none" && !*dry && os.Geteuid() != 0 {
		fmt.Fprintln(errw, "oppacrypt-cli: formatting needs root; run with sudo, or pass --fs none for an unformatted vault.")
		return exitError
	}
	if *dry {
		fmt.Fprintf(out, "Filesystem:   %s\n", *fsType)
		fmt.Fprintf(out, "Dry run, nothing written.\n")
		fmt.Fprintf(out, "Would create: %s\n", pos[0])
		fmt.Fprintf(out, "Size:         %d bytes (%.1f MiB), usable data area %d bytes\n", l.Size, float64(l.Size)/(1<<20), l.DataSize)
		fmt.Fprintf(out, "Encryption:   AES-256-XTS, PBKDF2-SHA512 with %d iterations\n", iters)
		return exitOK
	}
	pw, err := readPassword(*pwfd, true)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	defer clear(pw)
	if err := volume.Create(pos[0], size, pw, *pim); err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	// Read the new vault back before reporting success.
	r, err := volume.Verify(pos[0], pw, *pim)
	if err != nil || r.Primary.Err != nil || r.Backup.Err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli: the vault was written but did not verify; do not use it:", pos[0])
		return exitError
	}
	defer r.Wipe()
	if os.Geteuid() == 0 {
		// Under sudo the file was created by root; hand it to the user.
		// Chown the re-opened file, never the path: in a writable directory
		// the path could have been swapped for a symlink since Create.
		own, err := invokingUserFn()
		cf, cerr := openCreated(pos[0], l.Size)
		if err == nil && cerr != nil {
			err = cerr
		}
		if err == nil {
			err = cf.Chown(own.UID, own.GID)
		}
		if cf != nil {
			_ = cf.Close()
		}
		if err == nil && *fsType != "none" {
			holdSignals()
			err = session.Format(pos[0], r.Primary.Header, r.Layout, *fsType, own)
		}
		if err != nil {
			// This run created the file, so removing it loses nothing.
			_ = os.Remove(pos[0])
			fmt.Fprintln(errw, "oppacrypt-cli: create failed, vault removed:", err)
			return exitError
		}
	}
	fmt.Fprintf(out, "Created %s: %d bytes, usable data area %d bytes. Both headers verified.\n", pos[0], l.Size, l.DataSize)
	if *fsType == "none" {
		fmt.Fprintln(out, "The vault has no filesystem.")
	} else {
		fmt.Fprintf(out, "Formatted as %s.\n", *fsType)
	}
	return exitOK
}

func cmdCreatePkexec(vaultPath string, size int64, fsType string, pim, iters int, dry bool, pwfd int, own session.Owner, out, errw io.Writer) int {
	if !filepath.IsAbs(vaultPath) {
		fmt.Fprintf(errw, "oppacrypt-cli: vault path %q must be absolute under pkexec\n", vaultPath)
		return exitError
	}
	l, err := session.CheckCreateForCaller(vaultPath, size, own)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	if dry {
		fmt.Fprintf(out, "Filesystem:   %s\n", fsType)
		fmt.Fprintf(out, "Dry run, nothing written.\n")
		fmt.Fprintf(out, "Would create: %s\n", vaultPath)
		fmt.Fprintf(out, "Size:         %d bytes (%.1f MiB), usable data area %d bytes\n", l.Size, float64(l.Size)/(1<<20), l.DataSize)
		fmt.Fprintf(out, "Encryption:   AES-256-XTS, PBKDF2-SHA512 with %d iterations\n", iters)
		return exitOK
	}
	pw, err := readPassword(pwfd, true)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	defer clear(pw)

	vf, l, removeCreated, closeParent, err := session.CreateVaultForCaller(vaultPath, size, own)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	fail := func(msg string, err error) int {
		_ = vf.Close()
		removeCreated()
		if err != nil {
			fmt.Fprintf(errw, "oppacrypt-cli: %s: %v\n", msg, err)
		} else {
			fmt.Fprintf(errw, "oppacrypt-cli: %s\n", msg)
		}
		return exitError
	}
	if err := volume.CreateOnFile(vf, l, pw, pim); err != nil {
		return fail("create failed, vault removed", err)
	}
	r, err := volume.VerifyFile(vf, l, pw, pim)
	if err != nil || r.Primary.Err != nil || r.Backup.Err != nil {
		if r != nil {
			r.Wipe()
		}
		return fail("the vault was written but did not verify; removed "+vaultPath, err)
	}
	defer r.Wipe()

	if fsType != "none" {
		holdSignals()
		if err := session.FormatFD(vf, vaultPath, r.Primary.Header, r.Layout, fsType, own); err != nil {
			return fail("create failed, vault removed", err)
		}
	}
	if err := vf.Close(); err != nil {
		removeCreated()
		fmt.Fprintln(errw, "oppacrypt-cli: create failed, vault removed:", err)
		return exitError
	}
	closeParent()

	fmt.Fprintf(out, "Created %s: %d bytes, usable data area %d bytes. Both headers verified.\n", vaultPath, l.Size, l.DataSize)
	if fsType == "none" {
		fmt.Fprintln(out, "The vault has no filesystem.")
	} else {
		fmt.Fprintf(out, "Formatted as %s.\n", fsType)
	}
	return exitOK
}

// openCreated re-opens a vault file this run just created, refusing symlinks
// and anything that is not a regular file of the expected size, so a path
// swapped in a user-writable directory cannot redirect the chown in create.
func openCreated(path string, size int64) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != size {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not the vault file this run created", path)
	}
	return f, nil
}

// checkVault validates pim, checks that vault is a regular file of valid size,
// and optionally requires the vault to be closed. Returns 0 on success or an
// exit code on failure.
func checkVault(vault string, pim int, closedAction string, errw io.Writer) int {
	if _, err := kdf.Iterations(pim); err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitUsage
	}
	if _, err := volume.Stat(vault); err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	if closedAction != "" {
		if loop, _ := session.LoopFor(vault); loop != "" {
			fmt.Fprintf(errw, "oppacrypt-cli: %s is already open (%s); %s.\n", vault, loop, closedAction)
			return exitBusy
		}
	}
	return exitOK
}

func cmdVerify(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(errw)
	pim := fs.Int("pim", 0, "PIM (0 = default)")
	pwfd := fs.Int("password-fd", -1, "read the password from this file descriptor")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprint(errw, usage)
		return exitUsage
	}
	if rc := checkVault(pos[0], *pim, "", errw); rc != exitOK {
		return rc
	}
	pw, err := readPassword(*pwfd, false)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	defer clear(pw)

	r, err := volume.Verify(pos[0], pw, *pim)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	defer r.Wipe()

	fmt.Fprintf(out, "Primary header: %s\n", describe(r.Primary.Err))
	fmt.Fprintf(out, "Backup header:  %s\n", describe(r.Backup.Err))
	pe, be := r.Primary.Err, r.Backup.Err
	switch {
	case pe == nil && be == nil:
		fmt.Fprintf(out, "Vault OK: %d-byte data area, AES-256-XTS, PBKDF2-SHA512.\n", r.Layout.DataSize)
		return exitOK
	case pe == nil || be == nil:
		fmt.Fprintln(errw, "oppacrypt-cli: one header is good and one is not; run 'oppacrypt-cli header-restore' to repair it.")
		return exitOneHeaderOK
	}
	return noHeader(r, errw)
}

func cmdPasswd(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("passwd", flag.ContinueOnError)
	fs.SetOutput(errw)
	pim := fs.Int("pim", 0, "current PIM (0 = default)")
	newPIM := fs.Int("new-pim", -1, "new PIM (-1 = keep current PIM)")
	dry := fs.Bool("dry-run", false, "verify current password and report, write nothing")
	pwfd := fs.Int("password-fd", -1, "read old and new passwords (two lines) from this file descriptor")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprint(errw, usage)
		return exitUsage
	}
	targetPIM := *pim
	if *newPIM >= 0 {
		targetPIM = *newPIM
	}
	targetIters, err := kdf.Iterations(targetPIM)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitUsage
	}
	vault := pos[0]
	if rc := checkVault(vault, *pim, "close it before changing the password", errw); rc != exitOK {
		return rc
	}

	var oldPW, newPW []byte
	if *pwfd >= 0 {
		oldPW, newPW, err = readPasswordPair(*pwfd)
	} else {
		oldPW, err = promptPassword("Current vault password: ", "", false)
	}
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	defer clear(oldPW)
	defer clear(newPW)

	r, err := volume.Verify(vault, oldPW, *pim)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	defer r.Wipe()
	h := r.Usable()
	if h == nil {
		return noHeader(r, errw)
	}
	if r.Primary.Err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli: warning: the primary header is damaged; using the backup header to recover the master key.")
	} else if r.Backup.Err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli: warning: the backup header is damaged; both headers will be rewritten.")
	}

	if *pwfd < 0 {
		newPW, err = promptPassword("New vault password: ", "Repeat new password: ", true)
		if err != nil {
			fmt.Fprintln(errw, "oppacrypt-cli:", err)
			return exitError
		}
		defer clear(newPW)
	}
	if *dry {
		fmt.Fprintf(out, "Dry run, nothing written.\nWould re-encrypt both headers of %s (PBKDF2-SHA512, %d iterations).\n", vault, targetIters)
		return exitOK
	}
	if err := volume.RewriteHeaders(vault, h, newPW, targetPIM); err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	fmt.Fprintf(out, "Password updated for %s. Both headers re-encrypted and verified.\n", vault)
	return exitOK
}

func cmdHeaderRestore(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("header-restore", flag.ContinueOnError)
	fs.SetOutput(errw)
	pim := fs.Int("pim", 0, "PIM (0 = default)")
	dry := fs.Bool("dry-run", false, "check both headers and report, write nothing")
	pwfd := fs.Int("password-fd", -1, "read the password from this file descriptor")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprint(errw, usage)
		return exitUsage
	}
	vault := pos[0]
	if rc := checkVault(vault, *pim, "close it before repairing headers", errw); rc != exitOK {
		return rc
	}
	pw, err := readPassword(*pwfd, false)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	defer clear(pw)

	r, err := volume.Verify(vault, pw, *pim)
	if err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	defer r.Wipe()

	pe, be := r.Primary.Err, r.Backup.Err
	if pe == nil && be == nil {
		fmt.Fprintln(out, "Both headers are already OK; nothing to repair.")
		return exitOK
	}
	if pe != nil && be != nil {
		return noHeader(r, errw)
	}
	targetOff := r.Layout.BackupOff
	which := "backup header from primary header"
	if pe != nil {
		targetOff = 0
		which = "primary header from backup header"
	}
	if *dry {
		fmt.Fprintf(out, "Dry run, nothing written.\nWould restore %s of %s (offset %d).\n", which, vault, targetOff)
		return exitOK
	}
	if err := volume.RepairHeader(vault, targetOff, r.Usable(), pw, *pim); err != nil {
		fmt.Fprintln(errw, "oppacrypt-cli:", err)
		return exitError
	}
	fmt.Fprintf(out, "Restored %s of %s. Both headers verified.\n", which, vault)
	return exitOK
}

// noHeader reports why neither header is usable and returns the exit code.
func noHeader(r *volume.Result, errw io.Writer) int {
	pe, be := r.Primary.Err, r.Backup.Err
	noMatch := func(err error) bool { return err == nil || errors.Is(err, header.ErrNoMatch) }
	switch {
	case errors.Is(pe, volume.ErrProfile) || errors.Is(be, volume.ErrProfile):
		fmt.Fprintln(errw, "oppacrypt-cli: the password is right but this volume is outside the supported profile; open it with VeraCrypt.")
		return exitProfile
	case noMatch(pe) && noMatch(be):
		fmt.Fprintln(errw, "oppacrypt-cli: wrong password or PIM, or not a VeraCrypt volume of the supported profile.")
		return exitNoMatch
	}
	fmt.Fprintln(errw, "oppacrypt-cli: both headers are damaged.")
	return exitError
}

func describe(err error) string {
	if err == nil {
		return "OK"
	}
	return err.Error()
}

// checkPasswordFD refuses a descriptor that cannot be a password handed over
// by the caller. This matters under sudo, which closes every descriptor
// above 2: the number is then reused by a file the Go runtime opens for
// itself (a cgroup file under /sys), and reading it would silently give a
// "password" nobody chose.
func checkPasswordFD(fd int) error {
	hint := fmt.Sprintf("file descriptor %d was not passed to oppacrypt-cli (sudo closes descriptors above 2; with sudo use --password-fd 0 and feed the password on standard input)", fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return errors.New(hint)
	}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFIFO, syscall.S_IFSOCK:
		return nil
	case syscall.S_IFREG:
		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		if err != nil || strings.HasPrefix(target, "/sys/") || strings.HasPrefix(target, "/proc/") {
			return errors.New(hint)
		}
		return nil
	case syscall.S_IFCHR:
		return fmt.Errorf("file descriptor %d is a terminal or device; omit --password-fd to be prompted", fd)
	}
	return errors.New(hint)
}

// fdReader reads directly from a caller-supplied file descriptor without
// wrapping it in os.File (whose GC finalizer would close the borrowed fd).
type fdReader int

func (r fdReader) Read(p []byte) (int, error) {
	for {
		n, err := syscall.Read(int(r), p)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, io.EOF
		}
		return n, nil
	}
}

// readPassword reads the password from fd, or prompts on the terminal with
// echo off when fd is negative, twice if confirm is set. It is never taken from the command line or
// the environment.
func readPassword(fd int, confirm bool) ([]byte, error) {
	if fd >= 0 {
		if err := checkPasswordFD(fd); err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(fdReader(fd), kdf.MaxPasswordLen+2))
		defer clear(b)
		if err != nil {
			return nil, fmt.Errorf("reading password from fd %d: %w", fd, err)
		}
		trimmed := bytes.TrimRight(b, "\r\n")
		if len(trimmed) == 0 || len(trimmed) > kdf.MaxPasswordLen {
			return nil, errors.New("password must be 1 to 128 bytes")
		}
		pw := make([]byte, len(trimmed))
		copy(pw, trimmed)
		return pw, nil
	}
	return promptPassword("Vault password: ", "Repeat password: ", confirm)
}

func promptPassword(prompt1, prompt2 string, confirm bool) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("no terminal to ask for the password; use --password-fd")
	}
	defer func() { _ = tty.Close() }()
	fmt.Fprint(tty, prompt1)
	pw, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return nil, err
	}
	if confirm {
		fmt.Fprint(tty, prompt2)
		again, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		same := err == nil && bytes.Equal(pw, again)
		clear(again)
		if !same {
			clear(pw)
			return nil, errors.New("passwords do not match")
		}
	}
	if len(pw) == 0 || len(pw) > kdf.MaxPasswordLen {
		clear(pw)
		return nil, errors.New("password must be 1 to 128 bytes")
	}
	return pw, nil
}

// readPasswordPair reads old and new passwords separated by a newline from fd.
func readPasswordPair(fd int) ([]byte, []byte, error) {
	if err := checkPasswordFD(fd); err != nil {
		return nil, nil, err
	}
	b, err := io.ReadAll(io.LimitReader(fdReader(fd), 2*kdf.MaxPasswordLen+6))
	defer clear(b)
	if err != nil {
		return nil, nil, fmt.Errorf("reading passwords from fd %d: %w", fd, err)
	}
	nl := bytes.IndexByte(b, '\n')
	if nl < 0 {
		return nil, nil, errors.New("passwd with --password-fd requires two lines: old password then new password")
	}
	rawOld := bytes.TrimRight(b[:nl], "\r")
	rawNew := bytes.TrimRight(b[nl+1:], "\r\n")
	if bytes.IndexByte(rawNew, '\n') >= 0 {
		return nil, nil, errors.New("unexpected extra line on --password-fd")
	}
	if len(rawOld) == 0 || len(rawOld) > kdf.MaxPasswordLen || len(rawNew) == 0 || len(rawNew) > kdf.MaxPasswordLen {
		return nil, nil, errors.New("password must be 1 to 128 bytes")
	}
	oldPW := make([]byte, len(rawOld))
	newPW := make([]byte, len(rawNew))
	copy(oldPW, rawOld)
	copy(newPW, rawNew)
	return oldPW, newPW, nil
}
