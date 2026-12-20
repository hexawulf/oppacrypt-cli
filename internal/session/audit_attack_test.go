package session

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Attack (13): while close runs, the caller keeps exchanging ~/Oppacrypt with
// a symlink to a directory that holds somebody else's mount of the same name.
// An unmount that looks the path up again would hit that mount.
func TestPkexecAttack13_CloseUnmountRace(t *testing.T) {
	requireRoot(t)
	useTempStateDir(t)
	own, base := testCallerOwner(t)
	const name = "octest-a13"
	victim := filepath.Join(base, "victim", name)
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := tool(nil, "mount", "-t", "tmpfs", "-o", "size=1M", "tmpfs", victim); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if mounted(victim) {
			_, _ = tool(nil, "umount", victim)
		}
	})
	vault, res := makeFormattedTestVault(t, base, name+".vc", testCallerUID, testCallerGID, 0o600)
	opp, swap := filepath.Join(own.Home, "Oppacrypt"), filepath.Join(own.Home, "swap")
	if err := os.Symlink(filepath.Dir(victim), swap); err != nil {
		t.Fatal(err)
	}

	for round := 0; round < 12; round++ {
		if _, err := Open(OpenOptions{Vault: vault, Name: name, Header: res.Usable(), Layout: res.Layout, Owner: own}); err != nil {
			t.Fatalf("round %d: open: %v", round, err)
		}
		var stop atomic.Bool
		done := make(chan error, 1)
		go func() {
			done <- AsFSUser(own, func() error {
				for !stop.Load() {
					if err := unix.Renameat2(unix.AT_FDCWD, opp, unix.AT_FDCWD, swap, unix.RENAME_EXCHANGE); err != nil {
						return err
					}
				}
				return nil
			})
		}()
		_, cerr := CloseFor(name, own)
		stop.Store(true)
		if err := <-done; err != nil {
			t.Fatalf("swapping: %v", err)
		}
		if fi, err := os.Lstat(opp); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			if err := unix.Renameat2(unix.AT_FDCWD, opp, unix.AT_FDCWD, swap, unix.RENAME_EXCHANGE); err != nil {
				t.Fatal(err)
			}
		}
		if !mounted(victim) {
			_, _ = Close(name)
			t.Fatalf("attack (13) succeeded in round %d: close unmounted somebody else's filesystem (close: %v)", round, cerr)
		}
		if cerr != nil {
			if _, err := CloseFor(name, own); err != nil {
				t.Fatalf("round %d: close after the race: %v (first: %v)", round, err, cerr)
			}
		}
	}
}

// Attack (14): a stale record names a loop device that now serves another file.
func TestPkexecAttack14_StaleLoopReused(t *testing.T) {
	requireRoot(t)
	useTempStateDir(t)
	dir := t.TempDir()
	foreign := filepath.Join(dir, "octest-foreign.img")
	if err := os.WriteFile(foreign, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	loop, err := tool(nil, "losetup", "--find", "--show", foreign)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if l, _ := LoopFor(foreign); l != "" {
			_, _ = tool(nil, "losetup", "-d", l)
		}
	})
	uid := testCallerUID
	if err := writeState(&State{
		Name: "octest-a14", Vault: filepath.Join(dir, "octest-a14.vc"), Loop: loop,
		Mapping: "oppacrypt-octest-a14", Mountpoint: filepath.Join(dir, "mp"), FS: "exfat", UID: &uid,
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = CloseFor("octest-a14", Owner{UID: testCallerUID, GID: testCallerGID, Mode: CallerPkexec})
	// The kernel may finish a detach a moment later, when udev lets go.
	for i := 0; i < 20; i++ {
		if l, _ := LoopFor(foreign); l == "" {
			t.Fatal("attack (14) succeeded: close detached a loop device that belongs to another file")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A vault must stay closable after the caller renamed ~/Oppacrypt.
func TestPkexecCloseAfterRename(t *testing.T) {
	requireRoot(t)
	useTempStateDir(t)
	own, base := testCallerOwner(t)
	vault, res := makeFormattedTestVault(t, base, "octest-a15.vc", testCallerUID, testCallerGID, 0o600)
	st, err := Open(OpenOptions{Vault: vault, Header: res.Usable(), Layout: res.Layout, Owner: own})
	if err != nil {
		t.Fatal(err)
	}
	opp := filepath.Join(own.Home, "Oppacrypt")
	if err := os.Rename(opp, opp+"-moved"); err != nil {
		t.Fatal(err)
	}
	if _, err := CloseFor(st.Name, own); err != nil {
		_ = os.Rename(opp+"-moved", opp)
		_, _ = Close(st.Name)
		t.Fatalf("close after rename: %v", err)
	}
}

// A busy vault stays open and reports ErrBusy.
func TestPkexecCloseBusy(t *testing.T) {
	requireRoot(t)
	useTempStateDir(t)
	own, base := testCallerOwner(t)
	vault, res := makeFormattedTestVault(t, base, "octest-a16.vc", testCallerUID, testCallerGID, 0o600)
	st, err := Open(OpenOptions{Vault: vault, Header: res.Usable(), Layout: res.Layout, Owner: own})
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(st.Mountpoint, "held"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = CloseFor(st.Name, own)
	if !errors.Is(err, ErrBusy) || !mounted(st.Mountpoint) {
		t.Errorf("busy close: err=%v mounted=%v", err, mounted(st.Mountpoint))
	}
	_ = f.Close()
	if _, err := CloseFor(st.Name, own); err != nil {
		t.Fatal(err)
	}
}

// Errors that reach the desktop panel must name the path.
func TestPkexecOpenErrorNamesPath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "octest-none.vc")
	_, _, err := OpenVaultForCaller(p, false, Owner{Mode: CallerPkexec})
	if err == nil || !strings.Contains(err.Error(), p) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error %v does not name %s", err, p)
	}
}
