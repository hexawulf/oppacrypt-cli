// Package session opens and closes vaults: loop device, dm-crypt mapping,
// filesystem and mount, plus the small state file that records an open
// vault. Everything here that changes the system needs root.
package session

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hexawulf/oppacrypt-cli/internal/header"
	"github.com/hexawulf/oppacrypt-cli/internal/volume"
)

// StateDir holds one JSON file per open vault. /run is cleared on reboot,
// like the mappings themselves. It holds no secrets.
var StateDir = "/run/oppacrypt"

const mappingPrefix = "oppacrypt-"

var (
	// ErrBusy means the vault, its name or its mountpoint is in use.
	ErrBusy = errors.New("busy")
	// ErrNoFS means the vault opened but holds no filesystem.
	ErrNoFS = errors.New("vault has no filesystem")
	// ErrNotOpen means no open vault matches.
	ErrNotOpen = errors.New("not open")

	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

	// Test-only hooks for TOCTOU attack tests; always nil in production.
	beforeAttachHook func()
	beforeMountHook  func()
)

// CallerMode describes how the process was invoked.
type CallerMode string

const (
	// CallerDirect means the process was invoked directly (not via sudo or pkexec).
	CallerDirect CallerMode = "direct"
	// CallerSudo means the process was invoked via sudo (SUDO_UID).
	CallerSudo CallerMode = "sudo"
	// CallerPkexec means the process was invoked via polkit pkexec (PKEXEC_UID).
	CallerPkexec CallerMode = "pkexec"
)

// State describes one open vault.
type State struct {
	Name              string    `json:"name"`
	Vault             string    `json:"vault"`
	Loop              string    `json:"loop"`
	Mapping           string    `json:"mapping"`
	Mountpoint        string    `json:"mountpoint"`
	FS                string    `json:"fs"`
	ReadOnly          bool      `json:"read_only"`
	CreatedMountpoint bool      `json:"created_mountpoint"`
	Opened            time.Time `json:"opened"`
	UID               *int      `json:"uid,omitempty"`
}

// Owner is the user a vault is opened for.
type Owner struct {
	UID, GID int
	Groups   []int
	Home     string
	Mode     CallerMode
}

// InvokingUser returns the user behind sudo or pkexec, or the current user.
func InvokingUser() (Owner, error) {
	return invokingUser(os.Geteuid(), os.Getuid(), os.LookupEnv)
}

func invokingUser(euid, uid int, lookupEnv func(string) (string, bool)) (Owner, error) {
	mode := CallerDirect
	if euid == 0 {
		sudoVal, sudoSet := lookupEnv("SUDO_UID")
		pkexecVal, pkexecSet := lookupEnv("PKEXEC_UID")
		if pkexecSet {
			n, err := parseUID("PKEXEC_UID", pkexecVal)
			if err != nil {
				return Owner{}, err
			}
			uid = n
			mode = CallerPkexec
		}
		if sudoSet {
			n, err := parseUID("SUDO_UID", sudoVal)
			if err != nil {
				return Owner{}, err
			}
			// pkexec of polkit 128 sets SUDO_UID as well, to the same user. The
			// stricter pkexec mode applies then.
			if pkexecSet && n != uid {
				return Owner{}, errors.New("SUDO_UID and PKEXEC_UID name different users; refusing to guess caller identity")
			}
			if !pkexecSet {
				uid = n
				mode = CallerSudo
			}
		}
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return Owner{}, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return Owner{}, err
	}
	var groups []int
	if gids, gerr := u.GroupIds(); gerr == nil {
		groups = make([]int, 0, len(gids))
		for _, gs := range gids {
			if g, perr := strconv.Atoi(gs); perr == nil {
				groups = append(groups, g)
			}
		}
	}
	return Owner{UID: uid, GID: gid, Groups: groups, Home: u.HomeDir, Mode: mode}, nil
}

func parseUID(name, raw string) (int, error) {
	if raw == "" {
		return 0, fmt.Errorf("bad %s %q", name, raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("bad %s %q", name, raw)
		}
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || n > math.MaxInt32 {
		return 0, fmt.Errorf("bad %s %q", name, raw)
	}
	return int(n), nil
}

// NameFor derives the default vault name from its file name.
func NameFor(vaultPath string) (string, error) {
	base := filepath.Base(vaultPath)
	name := strings.TrimSuffix(base, filepath.Ext(base))
	if err := CheckName(name); err != nil {
		return "", fmt.Errorf("cannot derive a name from %q; pass --name", base)
	}
	return name, nil
}

// CheckName validates a vault name.
func CheckName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("invalid name %q: use letters, digits, '-' and '_'", name)
	}
	return nil
}

// toolDirs is where the system programs live. The PATH of the process comes
// from the caller, and these programs run as root.
var toolDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

func findTool(name string) (string, error) {
	for _, dir := range toolDirs {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found in %s", name, strings.Join(toolDirs, ":"))
}

// tool runs a system program from toolDirs and returns its output.
func tool(stdin []byte, name string, args ...string) (string, error) {
	path, err := findTool(name)
	if err != nil {
		return "", err
	}
	cmd := exec.Command(path, args...) //nolint:gosec // G204: fixed directories, fixed names
	cmd.Env = []string{"PATH=" + strings.Join(toolDirs, ":"), "LC_ALL=C"}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return text, fmt.Errorf("%s: %v: %s", name, err, text)
	}
	return text, nil
}

// LoopFor returns the loop device backed by the file at path, or "" if
// there is none. It reads sysfs and needs no privileges. It also sees a
// vault opened by VeraCrypt or cryptsetup, and one opened under another name
// of the same file (a hard link): two devices over one file destroy its data.
func LoopFor(path string) (string, error) {
	abs, err := resolve(path)
	if err != nil {
		return "", err
	}
	self, serr := os.Stat(abs)
	files, _ := filepath.Glob("/sys/block/loop*/loop/backing_file")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		backing := strings.TrimSuffix(string(b), "\n")
		same := backing == abs
		if !same && serr == nil {
			fi, err := os.Stat(backing)
			same = err == nil && os.SameFile(fi, self)
		}
		if same {
			return "/dev/" + strings.Split(f, "/")[3], nil
		}
	}
	return "", nil
}

func resolve(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// mounted reports whether something is mounted exactly at dir.
func mounted(dir string) bool {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) > 4 && unescape(f[4]) == dir {
			return true
		}
	}
	return false
}

// unescape decodes the octal escapes the kernel uses in mountinfo.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func statePath(name string) string { return filepath.Join(StateDir, name+".json") }

func writeState(s *State) error {
	if err := os.MkdirAll(StateDir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := statePath(s.Name) + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, statePath(s.Name))
}

// List returns the recorded open vaults.
func List() ([]State, error) {
	// Glob hides read errors, and "cannot look" is not "nothing is open".
	if _, err := os.ReadDir(StateDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(StateDir, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []State
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		var s State
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if err := CheckName(s.Name); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Live reports whether the mapping recorded in s still exists.
func (s *State) Live() bool {
	_, err := os.Stat("/dev/mapper/" + s.Mapping)
	return err == nil
}

// Find returns the open vault matching target, which is a name or the path
// of a vault file.
func Find(target string) (*State, error) {
	all, err := List()
	if err != nil {
		return nil, err
	}
	abs, _ := resolve(target)
	for i := range all {
		if all[i].Name == target || (abs != "" && all[i].Vault == abs) {
			return &all[i], nil
		}
	}
	return nil, fmt.Errorf("%s: %w", target, ErrNotOpen)
}

// attach maps the vault's data area at /dev/mapper/<mapping> and returns
// the loop device. The master key reaches dmsetup on stdin, never in an
// argument list.
func attach(vault, mapping string, h *header.Header, l volume.Layout, readOnly bool) (loop string, err error) {
	args := []string{"--find", "--show"}
	if readOnly {
		args = append(args, "--read-only")
	}
	if loop, err = tool(nil, "losetup", append(args, vault)...); err != nil {
		return "", err
	}
	table := buildDMTable(l.DataSectors, h.MasterKey[:], loop)
	defer clear(table)

	dmArgs := []string{"create", mapping}
	if readOnly {
		dmArgs = append(dmArgs, "--readonly")
	}
	if _, err = tool(table, "dmsetup", dmArgs...); err != nil {
		_, _ = tool(nil, "losetup", "-d", loop)
		return "", err
	}
	return loop, nil
}

func buildDMTable(dataSectors int64, masterKey []byte, loop string) []byte {
	table := make([]byte, 0, 256)
	table = fmt.Appendf(table, "0 %d crypt aes-xts-plain64 ", dataSectors)
	table = hex.AppendEncode(table, masterKey)
	table = fmt.Appendf(table, " %d %s %d\n", volume.DataOffset/volume.SectorSize, loop, volume.DataOffset/volume.SectorSize)
	return table
}

func detach(mapping, loop string) error {
	var first error
	if _, err := os.Stat("/dev/mapper/" + mapping); err == nil {
		// --retry: udev often still has the device open for a moment
		// after mkfs or umount, which makes a plain remove fail as busy.
		if _, err := tool(nil, "dmsetup", "remove", "--retry", mapping); err != nil {
			first = err
		}
	}
	if loop != "" && first == nil {
		if _, err := os.Stat(loop); err == nil {
			if _, err := tool(nil, "losetup", "-d", loop); err != nil {
				first = err
			}
		}
	}
	return first
}

// formatMapping names the temporary mapping of this run. No vault can have
// that name: CheckName refuses a leading dot.
func formatMapping() string {
	return fmt.Sprintf("%s.format-%d", mappingPrefix, os.Getpid())
}

// Format writes a new filesystem into a closed vault. fs is "exfat" or
// "ext4". It destroys whatever the data area held.
func Format(vault string, h *header.Header, l volume.Layout, fs string, own Owner) error {
	if fs != "exfat" && fs != "ext4" {
		return fmt.Errorf("unsupported filesystem %q", fs)
	}
	abs, err := resolve(vault)
	if err != nil {
		return err
	}
	if loop, _ := LoopFor(abs); loop != "" {
		return fmt.Errorf("%s is attached to %s: %w", abs, loop, ErrBusy)
	}
	mapping := formatMapping()
	loop, err := attach(abs, mapping, h, l, false)
	if err != nil {
		return err
	}
	return formatMapped(mapping, loop, fs, own)
}

// FormatFD writes a new filesystem into an already-open vault file descriptor
// without re-opening by path.
func FormatFD(f *os.File, vaultPath string, h *header.Header, l volume.Layout, fs string, own Owner) error {
	if fs != "exfat" && fs != "ext4" {
		return fmt.Errorf("unsupported filesystem %q", fs)
	}
	mapping := formatMapping()
	loop, err := attachFD(f, vaultPath, mapping, h, l, false)
	if err != nil {
		return err
	}
	return formatMapped(mapping, loop, fs, own)
}

func formatMapped(mapping, loop, fs string, own Owner) error {
	dev := "/dev/mapper/" + mapping
	var err error
	if fs == "exfat" {
		_, err = tool(nil, "mkfs.exfat", "-L", "OPPACRYPT", dev)
	} else {
		_, err = tool(nil, "mkfs.ext4", "-q", "-m", "0", "-L", "Oppacrypt",
			"-E", fmt.Sprintf("root_owner=%d:%d,root_perms=700", own.UID, own.GID), dev)
	}
	if derr := detach(mapping, loop); err == nil {
		err = derr
	}
	return err
}

// OpenOptions are the inputs to Open.
type OpenOptions struct {
	Vault      string
	VaultFile  *os.File // optional already-open vault fd (used in pkexec mode)
	Name       string   // "" derives it from the file name
	Mountpoint string   // "" means <home>/Oppacrypt/<name>
	ReadOnly   bool
	Header     *header.Header
	Layout     volume.Layout
	Owner      Owner
}

// Open attaches, maps and mounts a vault and records it. On any failure it
// undoes the steps already taken.
func Open(o OpenOptions) (st *State, err error) {
	strict := o.Owner.Mode == CallerPkexec
	if strict {
		if o.Mountpoint != "" {
			return nil, errors.New("custom mountpoint is not allowed under pkexec")
		}
		if !filepath.IsAbs(o.Vault) {
			return nil, fmt.Errorf("vault path %q must be absolute under pkexec", o.Vault)
		}
	}

	var vaultFile *os.File
	var abs string
	switch {
	case o.VaultFile != nil:
		vaultFile = o.VaultFile
		if cur, rerr := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", vaultFile.Fd())); rerr == nil && !strings.HasSuffix(cur, " (deleted)") {
			abs = cur
		} else {
			abs = o.Vault
		}
	case strict:
		vf, canonical, oerr := OpenVaultForCaller(o.Vault, o.ReadOnly, o.Owner)
		if oerr != nil {
			return nil, oerr
		}
		defer func() { _ = vf.Close() }()
		vaultFile = vf
		abs = canonical
	default:
		abs, err = resolve(o.Vault)
		if err != nil {
			return nil, err
		}
	}

	name := o.Name
	if name == "" {
		if name, err = NameFor(abs); err != nil {
			return nil, err
		}
	} else if err = CheckName(name); err != nil {
		return nil, err
	}
	mapping := mappingPrefix + name
	if loop, _ := LoopFor(abs); loop != "" {
		return nil, fmt.Errorf("%s is already open (%s): %w", abs, loop, ErrBusy)
	}
	if _, serr := os.Stat("/dev/mapper/" + mapping); serr == nil {
		return nil, fmt.Errorf("the name %q is in use by another open vault: %w", name, ErrBusy)
	}

	var undo []func()
	defer func() {
		if err != nil {
			for i := len(undo) - 1; i >= 0; i-- {
				undo[i]()
			}
		}
	}()

	var mp string
	var mpFD = -1
	var created bool
	if strict {
		mpFD, mp, created, err = prepareMountpointStrict(name, o.Owner, &undo)
		if err != nil {
			return nil, err
		}
		defer func() {
			if mpFD >= 0 {
				_ = closeFD(mpFD)
			}
		}()
	} else {
		mp = o.Mountpoint
		if mp == "" {
			mp = filepath.Join(o.Owner.Home, "Oppacrypt", name)
		}
		if mp, err = filepath.Abs(mp); err != nil {
			return nil, err
		}
		created, err = prepareMountpoint(mp, o.Owner, &undo)
		if err != nil {
			return nil, err
		}
	}

	if beforeAttachHook != nil {
		beforeAttachHook()
	}
	var loop string
	if vaultFile != nil {
		loop, err = attachFD(vaultFile, abs, mapping, o.Header, o.Layout, o.ReadOnly)
	} else {
		loop, err = attach(abs, mapping, o.Header, o.Layout, o.ReadOnly)
	}
	if err != nil {
		return nil, err
	}
	undo = append(undo, func() { _ = detach(mapping, loop) })
	dev := "/dev/mapper/" + mapping

	// blkid exits 2 when it finds no filesystem signature.
	fs, _ := tool(nil, "blkid", "-o", "value", "-s", "TYPE", dev)
	var opts string
	switch fs {
	case "exfat":
		opts = fmt.Sprintf("nodev,nosuid,noexec,uid=%d,gid=%d,umask=077", o.Owner.UID, o.Owner.GID)
	case "ext4":
		// Otherwise the superblock decides, and it can ask for a kernel panic.
		opts = "nodev,nosuid,noexec,errors=remount-ro"
	case "":
		return nil, ErrNoFS
	default:
		return nil, fmt.Errorf("vault holds a %q filesystem; only exfat and ext4 are supported", fs)
	}
	if o.ReadOnly {
		opts = "ro," + opts
	}
	if beforeMountHook != nil {
		beforeMountHook()
	}
	if strict {
		if err = mountOnFD(dev, mpFD, mp, fs, o.ReadOnly, o.Owner); err != nil {
			return nil, err
		}
	} else {
		if _, err = tool(nil, "mount", "-t", fs, "-o", opts, dev, mp); err != nil {
			return nil, err
		}
	}
	undo = append(undo, func() {
		if strict {
			_ = unmountDevice(dev, mp)
			return
		}
		_, _ = tool(nil, "umount", mp)
	})

	ownerUID := o.Owner.UID
	st = &State{
		Name: name, Vault: abs, Loop: loop, Mapping: mapping, Mountpoint: mp,
		FS: fs, ReadOnly: o.ReadOnly, CreatedMountpoint: created,
		Opened: time.Now().UTC().Truncate(time.Second),
		UID:    &ownerUID,
	}
	if err = writeState(st); err != nil {
		return nil, err
	}
	return st, nil
}

// prepareMountpoint makes sure mp is an empty directory with nothing
// mounted on it, creating it (and missing parents) for the owner if needed.
func prepareMountpoint(mp string, own Owner, undo *[]func()) (created bool, err error) {
	fi, err := os.Lstat(mp)
	switch {
	case err == nil:
		if !fi.IsDir() {
			return false, fmt.Errorf("mountpoint %s is not a directory", mp)
		}
		if mp, err = filepath.EvalSymlinks(mp); err != nil {
			return false, err
		}
		if mounted(mp) {
			return false, fmt.Errorf("something is already mounted at %s: %w", mp, ErrBusy)
		}
		entries, err := os.ReadDir(mp)
		if err != nil {
			return false, err
		}
		if len(entries) > 0 {
			return false, fmt.Errorf("mountpoint %s is not empty", mp)
		}
		return false, nil
	case !errors.Is(err, os.ErrNotExist):
		return false, err
	}
	// Create missing directories top down, each owned by the user.
	var missing []string
	for d := mp; ; d = filepath.Dir(d) {
		fi, err := os.Lstat(d)
		if err == nil {
			if !fi.IsDir() {
				return false, fmt.Errorf("mountpoint ancestor %s is not a directory", d)
			}
			break
		}
		missing = append([]string{d}, missing...)
		if d == filepath.Dir(d) {
			break
		}
	}
	for _, d := range missing {
		if err := os.Mkdir(d, 0o700); err != nil {
			return false, err
		}
		dir := d
		*undo = append(*undo, func() { _ = os.Remove(dir) })
		if err := os.Chown(d, own.UID, own.GID); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Close unmounts and unmaps the open vault matching target (a name or a
// vault path). If the mountpoint is busy nothing is changed.
func Close(target string) (*State, error) {
	return CloseFor(target, Owner{Mode: CallerDirect})
}

// CloseFor unmounts and unmaps the open vault matching target on behalf of own.
func CloseFor(target string, own Owner) (*State, error) {
	if own.Mode == CallerPkexec && CheckName(target) != nil && !filepath.IsAbs(target) {
		return nil, fmt.Errorf("vault path %q must be absolute under pkexec", target)
	}
	st, err := Find(target)
	if err != nil {
		return nil, err
	}
	loop := st.Loop
	if own.Mode == CallerPkexec {
		if st.UID == nil {
			return st, fmt.Errorf("vault %q was opened without an owner record; close it with: sudo oppacrypt-cli close %s", st.Name, st.Name)
		}
		if *st.UID != own.UID {
			return st, fmt.Errorf("vault %q belongs to uid %d, not uid %d", st.Name, *st.UID, own.UID)
		}
		if st.Live() {
			if err := unmountDevice("/dev/mapper/"+st.Mapping, st.Mountpoint); err != nil {
				return st, err
			}
		} else if mounted(st.Mountpoint) {
			return st, fmt.Errorf("mount at %s does not belong to mapping %s; refusing to unmount", st.Mountpoint, st.Mapping)
		}
		if !loopBacksVault(st) {
			loop = ""
		}
	} else if mounted(st.Mountpoint) {
		if _, err := tool(nil, "umount", st.Mountpoint); err != nil {
			return st, fmt.Errorf("%w: %v", ErrBusy, err)
		}
	}
	if err := detach(st.Mapping, loop); err != nil {
		return st, err
	}
	if err := os.Remove(statePath(st.Name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return st, err
	}
	if st.CreatedMountpoint {
		if own.Mode == CallerPkexec {
			_ = AsFSUser(own, func() error {
				return os.Remove(st.Mountpoint)
			})
		} else {
			_ = os.Remove(st.Mountpoint) // only succeeds if empty
		}
	}
	return st, nil
}
