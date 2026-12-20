package session

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/hexawulf/oppacrypt-cli/internal/header"
	"github.com/hexawulf/oppacrypt-cli/internal/volume"
)

// AsFSUser runs fn on a dedicated locked OS thread whose filesystem UID, GID
// and supplementary groups are set to own. When own.Mode is not CallerPkexec
// or euid != 0, fn runs directly. The OS thread is intentionally not unlocked
// so the Go runtime terminates it on return, preventing credential bleed.
func AsFSUser(own Owner, fn func() error) error {
	if os.Geteuid() != 0 || own.Mode != CallerPkexec {
		return fn()
	}
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := setThreadFSCreds(own); err != nil {
			errCh <- err
			return
		}
		err := fn()
		_ = restoreThreadFSCreds()
		errCh <- err
	}()
	return <-errCh
}

func setThreadFSCreds(own Owner) error {
	if own.UID < 0 || own.GID < 0 {
		return fmt.Errorf("invalid caller uid/gid %d:%d", own.UID, own.GID)
	}
	var gids []uint32
	for _, g := range own.Groups {
		if g >= 0 {
			gids = append(gids, uint32(g)) //nolint:gosec // G115: g >= 0 validated above
		}
	}
	var first *uint32
	if len(gids) > 0 {
		first = &gids[0]
	}
	// The conversion must sit in the call itself: a uintptr held in a variable
	// keeps neither the array alive nor its address valid.
	if _, _, e1 := unix.RawSyscall(unix.SYS_SETGROUPS, uintptr(len(gids)), uintptr(unsafe.Pointer(first)), 0); e1 != 0 { //nolint:gosec // G103: setgroups takes a gid_t array
		return fmt.Errorf("setgroups: %w", e1)
	}
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSGID, uintptr(own.GID), 0, 0)
	curGID, _, _ := unix.RawSyscall(unix.SYS_SETFSGID, ^uintptr(0), 0, 0)
	if int(curGID) != own.GID { //nolint:gosec // G115: kernel gid_t fits in int on 64-bit Linux
		return fmt.Errorf("setfsgid(%d) did not apply (got %d)", own.GID, curGID)
	}
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSUID, uintptr(own.UID), 0, 0)
	curUID, _, _ := unix.RawSyscall(unix.SYS_SETFSUID, ^uintptr(0), 0, 0)
	if int(curUID) != own.UID { //nolint:gosec // G115: kernel uid_t fits in int on 64-bit Linux
		return fmt.Errorf("setfsuid(%d) did not apply (got %d)", own.UID, curUID)
	}
	return nil
}

func restoreThreadFSCreds() error {
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSUID, 0, 0, 0)
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSGID, 0, 0, 0)
	_, _, e1 := unix.RawSyscall(unix.SYS_SETGROUPS, 0, 0, 0)
	if e1 != 0 {
		return e1
	}
	return nil
}

// OpenVaultForCaller opens vaultPath once using the caller's filesystem
// permissions (refusing relative paths and trailing symlinks in pkexec mode).
// Returns the open *os.File and its canonical path from /proc/self/fd.
func OpenVaultForCaller(vaultPath string, readOnly bool, own Owner) (*os.File, string, error) {
	if own.Mode == CallerPkexec && !filepath.IsAbs(vaultPath) {
		return nil, "", fmt.Errorf("vault path %q must be absolute under pkexec", vaultPath)
	}
	flags := unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if readOnly {
		flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	}
	var fd int
	err := AsFSUser(own, func() error {
		var oerr error
		fd, oerr = unix.Open(vaultPath, flags, 0)
		return oerr
	})
	if err != nil {
		return nil, "", pathError("open", vaultPath, err)
	}
	f := os.NewFile(uintptr(fd), vaultPath) //nolint:gosec // G115: valid non-negative fd from unix.Open
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, "", err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, "", fmt.Errorf("%s is not a regular file", vaultPath)
	}
	canonical, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		_ = f.Close()
		return nil, "", err
	}
	return f, canonical, nil
}

// CheckCreateForCaller validates creating a vault at vaultPath under the
// caller's filesystem permissions without writing anything.
func CheckCreateForCaller(vaultPath string, size int64, own Owner) (volume.Layout, error) {
	if own.Mode == CallerPkexec && !filepath.IsAbs(vaultPath) {
		return volume.Layout{}, fmt.Errorf("vault path %q must be absolute under pkexec", vaultPath)
	}
	l, err := volume.CheckLayout(size)
	if err != nil {
		return volume.Layout{}, err
	}
	parent, base, err := splitCreatePath(vaultPath)
	if err != nil {
		return volume.Layout{}, err
	}
	err = AsFSUser(own, func() error {
		pfd, oerr := openDirNoSymlinks(parent)
		if oerr != nil {
			return pathError("open", parent, oerr)
		}
		defer func() { _ = unix.Close(pfd) }()
		var st unix.Stat_t
		if serr := unix.Fstatat(pfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); serr == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite", vaultPath)
		} else if !errors.Is(serr, unix.ENOENT) {
			return pathError("stat", vaultPath, serr)
		}
		return checkFreeSpaceFD(pfd, size)
	})
	if err != nil {
		return volume.Layout{}, err
	}
	return l, nil
}

// CreateVaultForCaller creates a new vault file at vaultPath using the caller's
// filesystem permissions, refusing any symlink along the parent path or target.
// The returned removeFn removes the created file via unlinkat as the caller and
// closes the parent directory descriptor; closeParentFn closes the parent fd on
// success without unlinking.
func CreateVaultForCaller(vaultPath string, size int64, own Owner) (file *os.File, layout volume.Layout, removeFn func(), closeParentFn func(), err error) {
	if own.Mode == CallerPkexec && !filepath.IsAbs(vaultPath) {
		return nil, volume.Layout{}, nil, nil, fmt.Errorf("vault path %q must be absolute under pkexec", vaultPath)
	}
	l, err := volume.CheckLayout(size)
	if err != nil {
		return nil, volume.Layout{}, nil, nil, err
	}
	parent, base, err := splitCreatePath(vaultPath)
	if err != nil {
		return nil, volume.Layout{}, nil, nil, err
	}
	var parentFD, fileFD int
	parentFD = -1
	fileFD = -1
	err = AsFSUser(own, func() error {
		var oerr error
		parentFD, oerr = openDirNoSymlinks(parent)
		if oerr != nil {
			return pathError("open", parent, oerr)
		}
		if ferr := checkFreeSpaceFD(parentFD, size); ferr != nil {
			_ = unix.Close(parentFD)
			parentFD = -1
			return ferr
		}
		fileFD, oerr = unix.Openat(parentFD, base, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if oerr != nil {
			_ = unix.Close(parentFD)
			parentFD = -1
			return pathError("create", vaultPath, oerr)
		}
		return nil
	})
	if err != nil {
		return nil, volume.Layout{}, nil, nil, err
	}
	f := os.NewFile(uintptr(fileFD), vaultPath) //nolint:gosec // G115: valid non-negative fd from unix.Openat
	closedParent := false
	closeParent := func() {
		if !closedParent && parentFD >= 0 {
			closedParent = true
			_ = unix.Close(parentFD)
		}
	}
	remove := func() {
		if !closedParent && parentFD >= 0 {
			_ = AsFSUser(own, func() error {
				return unix.Unlinkat(parentFD, base, 0)
			})
			closeParent()
		}
	}
	return f, l, remove, closeParent, nil
}

// pathError names the path in an error from a raw system call, and explains
// ELOOP, whose own text ("too many levels of symbolic links") misleads here.
func pathError(op, path string, err error) error {
	if errors.Is(err, unix.ELOOP) {
		return fmt.Errorf("%s %s: the path contains a symbolic link; use the real path: %w", op, path, err)
	}
	return &os.PathError{Op: op, Path: path, Err: err}
}

func closeFD(fd int) error {
	return unix.Close(fd)
}

func splitCreatePath(vaultPath string) (string, string, error) {
	cleaned := filepath.Clean(vaultPath)
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "", "", fmt.Errorf("invalid vault path %q", vaultPath)
	}
	return filepath.Dir(cleaned), base, nil
}

func openDirNoSymlinks(dir string) (int, error) {
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	}
	return unix.Openat2(unix.AT_FDCWD, dir, how)
}

func checkFreeSpaceFD(fd int, size int64) error {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return err
	}
	free := int64(st.Bavail) * int64(st.Bsize) //nolint:gosec // G115: filesystem free bytes
	if free < size {
		return fmt.Errorf("not enough free space: need %d bytes, have %d", size, free)
	}
	return nil
}

// attachFD attaches an already-open vault file descriptor directly to a free
// loop device via ioctl (no second path lookup), then builds the dm-crypt
// mapping with the master key delivered over stdin.
func attachFD(f *os.File, vaultPath, mapping string, h *header.Header, l volume.Layout, readOnly bool) (string, error) {
	curPath, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return "", fmt.Errorf("checking vault descriptor: %w", err)
	}
	if strings.HasSuffix(curPath, " (deleted)") {
		return "", errors.New("vault file was unlinked or replaced before attach")
	}

	ctlFD, err := unix.Open("/dev/loop-control", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("opening /dev/loop-control: %w", err)
	}
	defer func() { _ = unix.Close(ctlFD) }()

	var loop string
	for attempt := 0; attempt < 8; attempt++ {
		idx, err := unix.IoctlRetInt(ctlFD, unix.LOOP_CTL_GET_FREE)
		if err != nil {
			return "", fmt.Errorf("LOOP_CTL_GET_FREE: %w", err)
		}
		candidate := fmt.Sprintf("/dev/loop%d", idx)
		lfd, err := unix.Open(candidate, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.EBUSY) {
				continue
			}
			return "", fmt.Errorf("opening %s: %w", candidate, err)
		}
		err = unix.IoctlSetInt(lfd, unix.LOOP_SET_FD, int(f.Fd())) //nolint:gosec // G115: valid fd fits in int
		if err != nil {
			_ = unix.Close(lfd)
			if errors.Is(err, unix.EBUSY) {
				continue
			}
			return "", fmt.Errorf("LOOP_SET_FD on %s: %w", candidate, err)
		}
		var info unix.LoopInfo64
		if readOnly {
			info.Flags = unix.LO_FLAGS_READ_ONLY
		}
		copy(info.File_name[:len(info.File_name)-1], vaultPath)
		if err := unix.IoctlLoopSetStatus64(lfd, &info); err != nil {
			_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(lfd), unix.LOOP_CLR_FD, 0) //nolint:gosec // G115
			_ = unix.Close(lfd)
			return "", fmt.Errorf("LOOP_SET_STATUS64 on %s: %w", candidate, err)
		}
		_ = unix.Close(lfd)
		loop = candidate
		break
	}
	if loop == "" {
		return "", errors.New("could not acquire a free loop device")
	}

	table := buildDMTable(l.DataSectors, h.MasterKey[:], loop)
	defer clear(table)

	dmArgs := []string{"create", mapping}
	if readOnly {
		dmArgs = append(dmArgs, "--readonly")
	}
	if _, err := tool(table, "dmsetup", dmArgs...); err != nil {
		_, _ = tool(nil, "losetup", "-d", loop)
		return "", err
	}
	return loop, nil
}

// prepareMountpointStrict creates/opens <own.Home>/Oppacrypt/<name> using
// caller credentials, forbidding symlinks anywhere below own.Home, verifying
// caller ownership and emptiness, and returning an open directory descriptor
// that mount(2) targets directly via /proc/self/fd.
func prepareMountpointStrict(name string, own Owner, undo *[]func()) (mpFD int, expectedMP string, created bool, err error) {
	mpFD = -1
	err = AsFSUser(own, func() error {
		homeFD, oerr := unix.Open(own.Home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if oerr != nil {
			return fmt.Errorf("opening home directory %s: %w", own.Home, oerr)
		}
		defer func() { _ = unix.Close(homeFD) }()

		resolvedHome, rerr := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", homeFD))
		if rerr != nil {
			return rerr
		}

		if merr := unix.Mkdirat(homeFD, "Oppacrypt", 0o700); merr != nil && !errors.Is(merr, unix.EEXIST) {
			return fmt.Errorf("creating Oppacrypt directory: %w", merr)
		}
		baseFD, oerr := unix.Openat(homeFD, "Oppacrypt", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oerr != nil {
			return fmt.Errorf("opening Oppacrypt directory: %w", oerr)
		}
		defer func() { _ = unix.Close(baseFD) }()

		var baseSt unix.Stat_t
		if serr := unix.Fstat(baseFD, &baseSt); serr != nil {
			return serr
		}
		if baseSt.Mode&unix.S_IFMT != unix.S_IFDIR || int(baseSt.Uid) != own.UID { //nolint:gosec // G115: uid comparison
			return fmt.Errorf("%s/Oppacrypt must be a directory owned by uid %d", resolvedHome, own.UID)
		}

		if merr := unix.Mkdirat(baseFD, name, 0o700); merr == nil {
			created = true
		} else if !errors.Is(merr, unix.EEXIST) {
			return fmt.Errorf("creating mountpoint %s: %w", name, merr)
		}

		lfd, oerr := unix.Openat(baseFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oerr != nil {
			return fmt.Errorf("opening mountpoint %s: %w", name, oerr)
		}
		var mpSt unix.Stat_t
		if serr := unix.Fstat(lfd, &mpSt); serr != nil {
			_ = unix.Close(lfd)
			return serr
		}
		if mpSt.Mode&unix.S_IFMT != unix.S_IFDIR || int(mpSt.Uid) != own.UID { //nolint:gosec // G115: uid comparison
			_ = unix.Close(lfd)
			return fmt.Errorf("mountpoint %s must be a directory owned by uid %d", name, own.UID)
		}
		expectedMP = filepath.Join(resolvedHome, "Oppacrypt", name)
		if mpSt.Dev != baseSt.Dev || mounted(expectedMP) {
			_ = unix.Close(lfd)
			return fmt.Errorf("something is already mounted at %s: %w", expectedMP, ErrBusy)
		}

		dupFD, derr := unix.FcntlInt(uintptr(lfd), unix.F_DUPFD_CLOEXEC, 0) //nolint:gosec // G115: valid fd
		if derr != nil {
			_ = unix.Close(lfd)
			return derr
		}
		dirFile := os.NewFile(uintptr(dupFD), expectedMP) //nolint:gosec // G115: valid fd
		names, rderr := dirFile.Readdirnames(1)
		_ = dirFile.Close()
		if rderr != nil && !errors.Is(rderr, io.EOF) {
			_ = unix.Close(lfd)
			return rderr
		}
		if len(names) > 0 {
			_ = unix.Close(lfd)
			return fmt.Errorf("mountpoint %s is not empty", expectedMP)
		}

		mpFD = lfd
		return nil
	})
	if err != nil {
		return -1, "", false, err
	}
	if created {
		mpCopy := expectedMP
		*undo = append(*undo, func() {
			_ = AsFSUser(own, func() error {
				return os.Remove(mpCopy)
			})
		})
	}
	return mpFD, expectedMP, created, nil
}

// mountOnFD mounts dev onto the exact open directory descriptor mpFD via
// /proc/self/fd/<mpFD>, checking before and after mount(2) that mpFD still
// resolves to expectedMP.
func mountOnFD(dev string, mpFD int, expectedMP, fs string, readOnly bool, own Owner) error {
	fdPath := fmt.Sprintf("/proc/self/fd/%d", mpFD)
	before, err := os.Readlink(fdPath)
	if err != nil {
		return fmt.Errorf("verifying mountpoint descriptor: %w", err)
	}
	if before != expectedMP {
		return fmt.Errorf("mountpoint changed before mount (expected %s, now %s)", expectedMP, before)
	}

	var flags uintptr = unix.MS_NODEV | unix.MS_NOSUID | unix.MS_NOEXEC
	if readOnly {
		flags |= unix.MS_RDONLY
	}
	var data string
	switch fs {
	case "exfat":
		data = fmt.Sprintf("uid=%d,gid=%d,umask=077", own.UID, own.GID)
	case "ext4":
		// Otherwise the superblock decides, and it can ask for a kernel panic.
		data = "errors=remount-ro"
	}
	if err := unix.Mount(dev, fdPath, fs, flags, data); err != nil {
		return fmt.Errorf("mount %s on %s: %w", dev, expectedMP, err)
	}

	after, err := os.Readlink(fdPath)
	if err != nil || after != expectedMP {
		// Directory moved during mount(2); undo it wherever the mount is now.
		_ = unmountDevice(dev, after)
		return fmt.Errorf("mountpoint changed during mount (expected %s, now %s)", expectedMP, after)
	}
	return nil
}

// mountsOf returns where the block device dev is mounted, from mountinfo.
// The kernel keeps these paths current when a parent directory is renamed.
func mountsOf(rdev uint64) ([]string, error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	want := fmt.Sprintf("%d:%d", unix.Major(rdev), unix.Minor(rdev))
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 4 && f[2] == want {
			out = append(out, unescape(f[4]))
		}
	}
	return out, nil
}

// unmountDevice unmounts the filesystem on dev and nothing else. The caller
// can rename directories or plant symlinks at any moment, so the mount is
// found by device, its parent is opened without following symlinks, the entry
// below that descriptor is checked to be this device, and umount2 acts on that
// entry. A mountpoint cannot be renamed or replaced while it is mounted.
// prefer decides when the device is mounted in more than one place.
func unmountDevice(dev, prefer string) error {
	var ds unix.Stat_t
	if err := unix.Stat(dev, &ds); err != nil {
		return pathError("stat", dev, err)
	}
	mounts, err := mountsOf(ds.Rdev)
	if err != nil {
		return err
	}
	if len(mounts) == 0 {
		return nil
	}
	target := mounts[0]
	for _, m := range mounts {
		if m == prefer {
			target = m
		}
	}
	if len(mounts) > 1 && target != prefer {
		return fmt.Errorf("%s is mounted in %d places, none of them %s: %w", dev, len(mounts), prefer, ErrBusy)
	}

	parent, base := filepath.Split(target)
	pfd, err := unix.Openat2(unix.AT_FDCWD, parent, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return pathError("open", parent, err)
	}
	defer func() { _ = unix.Close(pfd) }()
	var st unix.Stat_t
	if err := unix.Fstatat(pfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return pathError("stat", target, err)
	}
	if st.Dev != ds.Rdev {
		return fmt.Errorf("the mount at %s moved or does not belong to %s; refusing to unmount", target, dev)
	}
	if err := unix.Unmount(fmt.Sprintf("/proc/self/fd/%d/%s", pfd, base), unix.UMOUNT_NOFOLLOW); err != nil {
		if errors.Is(err, unix.EBUSY) {
			return fmt.Errorf("%w: %s is in use", ErrBusy, target)
		}
		return pathError("unmount", target, err)
	}
	return nil
}

// loopBacksVault reports whether st.Loop still serves this vault. A record can
// outlive its mapping, and the kernel hands free loop numbers to others.
func loopBacksVault(st *State) bool {
	if st.Loop == "" {
		return false
	}
	var ds unix.Stat_t
	if err := unix.Stat("/dev/mapper/"+st.Mapping, &ds); err == nil {
		_, err := os.Stat(fmt.Sprintf("/sys/dev/block/%d:%d/slaves/%s",
			unix.Major(ds.Rdev), unix.Minor(ds.Rdev), filepath.Base(st.Loop)))
		return err == nil
	}
	b, err := os.ReadFile(filepath.Join("/sys/block", filepath.Base(st.Loop), "loop/backing_file"))
	return err == nil && strings.TrimSuffix(string(b), "\n") == st.Vault
}
