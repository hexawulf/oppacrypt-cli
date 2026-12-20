package session

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hexawulf/oppacrypt-cli/internal/volume"
)

const (
	testCallerUID = 1000
	testCallerGID = 1000
	testVaultPass = "octest-attack-pass"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root (run compiled test binary with sudo)")
	}
}

func testCallerOwner(t *testing.T) (Owner, string) {
	t.Helper()
	base := t.TempDir()
	// As root, t.TempDir's parent is 0700 root:root. The caller could not even
	// reach the vault, and every attack would "fail" for the wrong reason.
	if err := os.Chmod(filepath.Dir(base), 0o755); err != nil { //nolint:gosec // G302: the caller must be able to enter it
		t.Fatal(err)
	}
	if err := os.Chown(base, testCallerUID, testCallerGID); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(home, testCallerUID, testCallerGID); err != nil {
		t.Fatal(err)
	}
	return Owner{
		UID:    testCallerUID,
		GID:    testCallerGID,
		Groups: []int{testCallerGID},
		Home:   home,
		Mode:   CallerPkexec,
	}, base
}

func makeFormattedTestVault(t *testing.T, dir, filename string, ownerUID, ownerGID int, mode os.FileMode) (string, *volume.Result) {
	t.Helper()
	path := filepath.Join(dir, filename)
	if err := volume.Create(path, 4<<20, []byte(testVaultPass), 1); err != nil {
		t.Fatalf("volume.Create: %v", err)
	}
	res, err := volume.Open(path, []byte(testVaultPass), 1)
	if err != nil || res.Usable() == nil {
		t.Fatalf("volume.Open: %v", err)
	}
	t.Cleanup(res.Wipe)
	if err := Format(path, res.Usable(), res.Layout, "exfat", Owner{UID: ownerUID, GID: ownerGID, Mode: CallerDirect}); err != nil {
		t.Fatalf("Format: %v", err)
	}
	if err := os.Chown(path, ownerUID, ownerGID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path, res
}

func useTempStateDir(t *testing.T) {
	t.Helper()
	old := StateDir
	StateDir = t.TempDir()
	t.Cleanup(func() { StateDir = old })
}

// Attack (5): ~/Oppacrypt is a symlink to a root-owned directory.
func TestPkexecAttack05_BaseDirSymlink(t *testing.T) {
	requireRoot(t)
	useTempStateDir(t)
	own, base := testCallerOwner(t)

	rootTarget := filepath.Join(base, "root-target")
	if err := os.MkdirAll(filepath.Join(rootTarget, "octest-a5"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rootTarget, filepath.Join(own.Home, "Oppacrypt")); err != nil {
		t.Fatal(err)
	}

	vault, res := makeFormattedTestVault(t, base, "octest-a5.vc", testCallerUID, testCallerGID, 0o600)
	st, err := Open(OpenOptions{
		Vault: vault, Name: "octest-a5", Header: res.Usable(), Layout: res.Layout, Owner: own,
	})
	if err == nil {
		t.Cleanup(func() { _, _ = Close(st.Name) })
		t.Fatalf("attack (5) succeeded: mounted through ~/Oppacrypt symlink into root-owned dir at %s", st.Mountpoint)
	}
	if mounted(filepath.Join(rootTarget, "octest-a5")) {
		_, _ = tool(nil, "umount", filepath.Join(rootTarget, "octest-a5"))
		t.Fatalf("attack (5): root-owned target subdir was mounted")
	}
}

// Attack (6): ~/Oppacrypt/<name> is a symlink (and subcase: root-owned directory).
func TestPkexecAttack06_LeafMountpointSymlinkAndOwner(t *testing.T) {
	requireRoot(t)
	useTempStateDir(t)
	own, base := testCallerOwner(t)

	oppDir := filepath.Join(own.Home, "Oppacrypt")
	if err := os.Mkdir(oppDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(oppDir, testCallerUID, testCallerGID); err != nil {
		t.Fatal(err)
	}

	t.Run("symlink_leaf", func(t *testing.T) {
		rootTarget := filepath.Join(base, "leaf-target")
		if err := os.Mkdir(rootTarget, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(rootTarget, filepath.Join(oppDir, "octest-a6-sym")); err != nil {
			t.Fatal(err)
		}
		vault, res := makeFormattedTestVault(t, base, "octest-a6-sym.vc", testCallerUID, testCallerGID, 0o600)
		st, err := Open(OpenOptions{
			Vault: vault, Name: "octest-a6-sym", Header: res.Usable(), Layout: res.Layout, Owner: own,
		})
		if err == nil {
			t.Cleanup(func() { _, _ = Close(st.Name) })
			t.Fatalf("attack (6a) succeeded: mounted through ~/Oppacrypt/<name> symlink at %s", st.Mountpoint)
		}
	})

	t.Run("root_owned_leaf", func(t *testing.T) {
		leaf := filepath.Join(oppDir, "octest-a6-root")
		if err := os.Mkdir(leaf, 0o755); err != nil {
			t.Fatal(err)
		}
		// Explicitly root-owned (0:0), not caller-owned.
		vault, res := makeFormattedTestVault(t, base, "octest-a6-root.vc", testCallerUID, testCallerGID, 0o600)
		st, err := Open(OpenOptions{
			Vault: vault, Name: "octest-a6-root", Header: res.Usable(), Layout: res.Layout, Owner: own,
		})
		if err == nil {
			t.Cleanup(func() { _, _ = Close(st.Name) })
			t.Fatalf("attack (6b) succeeded: mounted onto root-owned ~/Oppacrypt/<name> at %s", st.Mountpoint)
		}
	})
}

// Attack (7): vault file swapped between check and loop attach.
func TestPkexecAttack07_VaultSwappedBeforeAttach(t *testing.T) {
	requireRoot(t)
	useTempStateDir(t)
	own, base := testCallerOwner(t)

	// Create userVault (with marker "USER") and rootVault (cloned headers/key, marker "ROOT-SECRET", owned 0:0 0600).
	userVault, res := makeFormattedTestVault(t, base, "octest-a7-user.vc", testCallerUID, testCallerGID, 0o600)

	// Populate userVault with USER marker.
	setupMP := filepath.Join(base, "setup-mp")
	stSetup, err := Open(OpenOptions{
		Vault: userVault, Name: "octest-a7-setup", Mountpoint: setupMP,
		Header: res.Usable(), Layout: res.Layout, Owner: Owner{UID: 0, GID: 0, Home: base, Mode: CallerDirect},
	})
	if err != nil {
		t.Fatalf("setup open userVault: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stSetup.Mountpoint, "marker.txt"), []byte("USER"), 0o600); err != nil {
		_, _ = Close(stSetup.Name)
		t.Fatal(err)
	}
	if _, err := Close(stSetup.Name); err != nil {
		t.Fatalf("setup close userVault: %v", err)
	}

	// Clone userVault bytes into rootVault, write ROOT-SECRET, chmod 0600 root:root.
	raw, err := os.ReadFile(userVault)
	if err != nil {
		t.Fatal(err)
	}
	rootVault := filepath.Join(base, "octest-a7-root.vc")
	if err := os.WriteFile(rootVault, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	stRootSetup, err := Open(OpenOptions{
		Vault: rootVault, Name: "octest-a7-rsetup", Mountpoint: setupMP,
		Header: res.Usable(), Layout: res.Layout, Owner: Owner{UID: 0, GID: 0, Home: base, Mode: CallerDirect},
	})
	if err != nil {
		t.Fatalf("setup open rootVault: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stRootSetup.Mountpoint, "marker.txt"), []byte("ROOT-SECRET"), 0o600); err != nil {
		_, _ = Close(stRootSetup.Name)
		t.Fatal(err)
	}
	if _, err := Close(stRootSetup.Name); err != nil {
		t.Fatalf("setup close rootVault: %v", err)
	}
	if err := os.Chown(rootVault, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rootVault, 0o600); err != nil {
		t.Fatal(err)
	}

	// Open userVault file descriptor as caller, then swap userVault -> rootVault in beforeAttachHook.
	vf, err := os.OpenFile(userVault, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vf.Close() }()

	beforeAttachHook = func() {
		_ = os.Remove(userVault)
		_ = os.Symlink(rootVault, userVault)
	}
	t.Cleanup(func() { beforeAttachHook = nil })

	st, err := Open(OpenOptions{
		Vault: userVault, Name: "octest-a7", Header: res.Usable(), Layout: res.Layout, Owner: own,
	})
	if err == nil {
		t.Cleanup(func() { _, _ = Close(st.Name) })
		got, rerr := os.ReadFile(filepath.Join(st.Mountpoint, "marker.txt"))
		if rerr != nil {
			t.Fatalf("reading marker: %v", rerr)
		}
		if string(got) == "ROOT-SECRET" {
			t.Fatalf("attack (7) succeeded: swapped root-owned vault was attached and exposed ROOT-SECRET")
		}
	}
}

// Attack (8): mountpoint swapped between check and mount.
func TestPkexecAttack08_MountpointSwappedBeforeMount(t *testing.T) {
	requireRoot(t)
	useTempStateDir(t)
	own, base := testCallerOwner(t)

	oppDir := filepath.Join(own.Home, "Oppacrypt")
	if err := os.Mkdir(oppDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(oppDir, testCallerUID, testCallerGID); err != nil {
		t.Fatal(err)
	}
	mp := filepath.Join(oppDir, "octest-a8")
	if err := os.Mkdir(mp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(mp, testCallerUID, testCallerGID); err != nil {
		t.Fatal(err)
	}
	victimDir := filepath.Join(base, "victim-root-dir")
	if err := os.Mkdir(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}

	vault, res := makeFormattedTestVault(t, base, "octest-a8.vc", testCallerUID, testCallerGID, 0o600)

	beforeMountHook = func() {
		_ = os.Rename(mp, filepath.Join(oppDir, "octest-a8-moved"))
		_ = os.Symlink(victimDir, mp)
	}
	t.Cleanup(func() {
		beforeMountHook = nil
		if mounted(victimDir) {
			_, _ = tool(nil, "umount", victimDir)
		}
	})

	st, err := Open(OpenOptions{
		Vault: vault, Name: "octest-a8", Header: res.Usable(), Layout: res.Layout, Owner: own,
	})
	if err == nil {
		t.Cleanup(func() { _, _ = Close(st.Name) })
	}
	if mounted(victimDir) {
		t.Fatalf("attack (8) succeeded: vault was mounted onto swapped root-owned victimDir %s", victimDir)
	}
	if err == nil {
		t.Fatalf("attack (8): expected Open to fail after mountpoint swap, got mount at %s", st.Mountpoint)
	}
}

// Attack (9): closing another uid's vault under pkexec.
func TestPkexecAttack09_CloseOtherUID(t *testing.T) {
	useTempStateDir(t)
	otherUID := 65534
	st := &State{
		Name:       "octest-a9",
		Vault:      "/tmp/octest-a9.vc",
		Loop:       "",
		Mapping:    "oppacrypt-octest-a9",
		Mountpoint: filepath.Join(t.TempDir(), "mp"),
		FS:         "exfat",
		UID:        &otherUID,
	}
	if err := writeState(st); err != nil {
		t.Fatal(err)
	}

	_, err := CloseFor("octest-a9", Owner{UID: testCallerUID, GID: testCallerGID, Mode: CallerPkexec})
	if err == nil {
		t.Fatalf("attack (9) succeeded: uid %d closed vault owned by uid %d", testCallerUID, otherUID)
	}
	// State file must still exist untouched.
	if _, statErr := os.Stat(statePath("octest-a9")); statErr != nil {
		t.Fatalf("attack (9): state file was removed despite refusal: %v", statErr)
	}
}

// C2(g) mount-source check: pkexec close refuses to unmount a mount whose
// source does not match the vault's own dm-crypt mapping.
func TestPkexecAttack09b_CloseRefusesForeignMountSource(t *testing.T) {
	requireRoot(t)
	useTempStateDir(t)

	mp := filepath.Join(t.TempDir(), "foreign-mp")
	if err := os.Mkdir(mp, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := tool(nil, "mount", "-t", "tmpfs", "-o", "size=1M", "tmpfs", mp); err != nil {
		t.Fatalf("mount tmpfs: %v", err)
	}
	t.Cleanup(func() {
		if mounted(mp) {
			_, _ = tool(nil, "umount", mp)
		}
	})

	uid := testCallerUID
	st := &State{
		Name:       "octest-a9b",
		Vault:      "/tmp/octest-a9b.vc",
		Loop:       "",
		Mapping:    "oppacrypt-octest-a9b",
		Mountpoint: mp,
		FS:         "exfat",
		UID:        &uid,
	}
	if err := writeState(st); err != nil {
		t.Fatal(err)
	}

	_, err := CloseFor("octest-a9b", Owner{UID: testCallerUID, GID: testCallerGID, Mode: CallerPkexec})
	if err == nil {
		t.Fatalf("CloseFor unmounted foreign tmpfs mount")
	}
	if !mounted(mp) {
		t.Fatalf("foreign tmpfs mount was unmounted despite mismatch")
	}
}
