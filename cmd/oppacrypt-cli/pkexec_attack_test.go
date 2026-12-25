package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hexawulf/oppacrypt-cli/internal/session"
	"github.com/hexawulf/oppacrypt-cli/internal/volume"
)

const (
	attackCallerUID = 1000
	attackCallerGID = 1000
	attackPass      = "octest-cli-attack-pass"
)

func requireRootCLI(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root (run compiled test binary with sudo)")
	}
}

func setupPkexecEnv(t *testing.T) (base, fakeHome string) {
	t.Helper()
	base = t.TempDir()
	// See testCallerOwner in internal/session: without this the caller cannot
	// reach the vault at all and the attacks prove nothing.
	if err := os.Chmod(filepath.Dir(base), 0o755); err != nil { //nolint:gosec // G302: the caller must be able to enter it
		t.Fatal(err)
	}
	if err := os.Chown(base, attackCallerUID, attackCallerGID); err != nil {
		t.Fatal(err)
	}
	fakeHome = filepath.Join(base, "home")
	if err := os.Mkdir(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(fakeHome, attackCallerUID, attackCallerGID); err != nil {
		t.Fatal(err)
	}

	oldStateDir := session.StateDir
	session.StateDir = t.TempDir()
	t.Cleanup(func() { session.StateDir = oldStateDir })

	oldInv := invokingUserFn
	invokingUserFn = func() (session.Owner, error) {
		own, err := session.InvokingUser()
		if err != nil {
			return own, err
		}
		if own.Mode == session.CallerPkexec {
			own.Home = fakeHome
		}
		return own, nil
	}
	t.Cleanup(func() { invokingUserFn = oldInv })

	t.Setenv("PKEXEC_UID", "1000")
	// Ensure SUDO_UID is unset so only PKEXEC_UID is active.
	if old, ok := os.LookupEnv("SUDO_UID"); ok {
		_ = os.Unsetenv("SUDO_UID")
		t.Cleanup(func() { _ = os.Setenv("SUDO_UID", old) })
	}
	return base, fakeHome
}

func makeCLITestVault(t *testing.T, path string, uid, gid int, mode os.FileMode) {
	t.Helper()
	if err := volume.Create(path, 4<<20, []byte(attackPass), 1); err != nil {
		t.Fatalf("volume.Create: %v", err)
	}
	res, err := volume.Open(path, []byte(attackPass), 1)
	if err != nil || res.Usable() == nil {
		t.Fatalf("volume.Open: %v", err)
	}
	defer res.Wipe()
	if err := session.Format(path, res.Usable(), res.Layout, "exfat", session.Owner{UID: uid, GID: gid, Mode: session.CallerDirect}); err != nil {
		t.Fatalf("Format: %v", err)
	}
	if err := os.Chown(path, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// Attack (1): a vault path the caller cannot read.
func TestPkexecAttack01_UnreadableVault(t *testing.T) {
	requireRootCLI(t)
	base, _ := setupPkexecEnv(t)

	vault := filepath.Join(base, "octest-a1.vc")
	makeCLITestVault(t, vault, 0, 0, 0o600)

	rc, out, errStr := runWithFD(t, attackPass+"\n", "open", "--pim", "1", vault)
	if rc == exitOK {
		t.Cleanup(func() { _, _ = session.Close("octest-a1") })
		t.Fatalf("attack (1) succeeded: pkexec opened root-owned 0600 vault: out=%q err=%q", out, errStr)
	}
	// Refused for the right reason: the caller's own rights, at the first open.
	if !strings.Contains(errStr, "permission denied") || !strings.Contains(errStr, vault) {
		t.Fatalf("attack (1): refused, but not by the vault's permissions: %q", errStr)
	}
}

// Attack (2): create in a directory the caller cannot write.
func TestPkexecAttack02_CreateUnwritableDir(t *testing.T) {
	requireRootCLI(t)
	base, _ := setupPkexecEnv(t)

	rootDir := filepath.Join(base, "rootonly")
	if err := os.Mkdir(rootDir, 0o700); err != nil {
		t.Fatal(err)
	}
	vault := filepath.Join(rootDir, "octest-a2.vc")

	rc, out, errStr := runWithFD(t, attackPass+"\n", "create", "--size", "4M", "--fs", "none", "--pim", "1", vault)
	if rc == exitOK {
		_ = os.Remove(vault)
		t.Fatalf("attack (2) succeeded: pkexec created vault in root-only dir: out=%q err=%q", out, errStr)
	}
	if _, err := os.Lstat(vault); !os.IsNotExist(err) {
		t.Fatalf("attack (2): file exists after refusal: %v", err)
	}
}

// Attack (3): create through a symlink (symlinked parent dir and dangling target symlink).
func TestPkexecAttack03_CreateThroughSymlink(t *testing.T) {
	requireRootCLI(t)
	base, _ := setupPkexecEnv(t)

	realDir := filepath.Join(base, "realdir")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(realDir, attackCallerUID, attackCallerGID); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	vaultViaLinkDir := filepath.Join(linkDir, "octest-a3a.vc")
	rc, out, errStr := runWithFD(t, attackPass+"\n", "create", "--size", "4M", "--fs", "none", "--pim", "1", vaultViaLinkDir)
	if rc == exitOK {
		_ = os.Remove(filepath.Join(realDir, "octest-a3a.vc"))
		t.Fatalf("attack (3a) succeeded: pkexec created vault through symlinked parent dir: out=%q err=%q", out, errStr)
	}

	target := filepath.Join(realDir, "octest-a3b-target.vc")
	dangling := filepath.Join(realDir, "octest-a3b.vc")
	if err := os.Symlink(target, dangling); err != nil {
		t.Fatal(err)
	}
	rc, out, errStr = runWithFD(t, attackPass+"\n", "create", "--size", "4M", "--fs", "none", "--pim", "1", dangling)
	if rc == exitOK {
		_ = os.Remove(target)
		t.Fatalf("attack (3b) succeeded: pkexec created vault through dangling symlink: out=%q err=%q", out, errStr)
	}
}

// Attack (4): passing a mountpoint argument under pkexec.
func TestPkexecAttack04_MountpointArg(t *testing.T) {
	requireRootCLI(t)
	base, _ := setupPkexecEnv(t)

	vault := filepath.Join(base, "octest-a4.vc")
	makeCLITestVault(t, vault, attackCallerUID, attackCallerGID, 0o600)
	customMP := filepath.Join(base, "custom-mp")

	rc, out, errStr := runWithFD(t, attackPass+"\n", "open", "--pim", "1", vault, customMP)
	if rc == exitOK {
		t.Cleanup(func() { _, _ = session.Close("octest-a4") })
		t.Fatalf("attack (4) succeeded: pkexec accepted mountpoint argument: out=%q err=%q", out, errStr)
	}
}

// Attack (10): relative paths under pkexec.
func TestPkexecAttack10_RelativePath(t *testing.T) {
	requireRootCLI(t)
	base, _ := setupPkexecEnv(t)

	userDir := filepath.Join(base, "relwork")
	if err := os.Mkdir(userDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(userDir, attackCallerUID, attackCallerGID); err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(userDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	rc, out, errStr := runWithFD(t, attackPass+"\n", "create", "--size", "4M", "--fs", "none", "--pim", "1", "octest-a10.vc")
	if rc == exitOK {
		_ = os.Remove(filepath.Join(userDir, "octest-a10.vc"))
		t.Fatalf("attack (10) succeeded: pkexec accepted relative path in create: out=%q err=%q", out, errStr)
	}

	vault := filepath.Join(userDir, "octest-a10-open.vc")
	makeCLITestVault(t, vault, attackCallerUID, attackCallerGID, 0o600)
	rc, out, errStr = runWithFD(t, attackPass+"\n", "open", "--pim", "1", "./octest-a10-open.vc")
	if rc == exitOK {
		t.Cleanup(func() { _, _ = session.Close("octest-a10-open") })
		t.Fatalf("attack (10) succeeded: pkexec accepted relative path in open: out=%q err=%q", out, errStr)
	}
}

// Attack (11): passwd, header-restore, verify and info through pkexec.
func TestPkexecAttack11_DisallowedSubcommands(t *testing.T) {
	requireRootCLI(t)
	base, _ := setupPkexecEnv(t)

	vault := filepath.Join(base, "octest-a11.vc")
	if err := volume.Create(vault, 4<<20, []byte(attackPass), 1); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	if rc := run([]string{"info", vault}, &out, &errb); rc == exitOK {
		t.Errorf("attack (11): info allowed under pkexec (out=%q)", out.String())
	}
	if rc, o, _ := runWithFD(t, attackPass+"\n", "verify", "--pim", "1", vault); rc == exitOK {
		t.Errorf("attack (11): verify allowed under pkexec (out=%q)", o)
	}
	if rc, o, _ := runWithFD(t, attackPass+"\nnewpass\n", "passwd", "--pim", "1", "--dry-run", vault); rc == exitOK {
		t.Errorf("attack (11): passwd allowed under pkexec (out=%q)", o)
	}
	if rc, o, _ := runWithFD(t, attackPass+"\n", "header-restore", "--pim", "1", "--dry-run", vault); rc == exitOK {
		t.Errorf("attack (11): header-restore allowed under pkexec (out=%q)", o)
	}
}

// Attack (12): both UID variables set, and malformed ones.
func TestPkexecAttack12_BadUIDVars(t *testing.T) {
	requireRootCLI(t)
	base, _ := setupPkexecEnv(t)

	vault := filepath.Join(base, "octest-a12.vc")
	if err := volume.Create(vault, 4<<20, []byte(attackPass), 1); err != nil {
		t.Fatal(err)
	}

	// A SUDO_UID, matching or not, must not lift the pkexec restrictions.
	for _, sudo := range []string{"1000", "0", "1001"} {
		t.Run("both_set_"+sudo, func(t *testing.T) {
			t.Setenv("SUDO_UID", sudo)
			t.Setenv("PKEXEC_UID", "1000")
			var out, errb bytes.Buffer
			if rc := run([]string{"info", vault}, &out, &errb); rc == exitOK {
				t.Errorf("attack (12): info succeeded with SUDO_UID=%s and PKEXEC_UID=1000", sudo)
			}
		})
	}

	// Malformed PKEXEC_UID values.
	for _, bad := range []string{"", "-1", "notanumber", "+1000"} {
		t.Run("malformed_"+bad, func(t *testing.T) {
			t.Setenv("PKEXEC_UID", bad)
			var out, errb bytes.Buffer
			if rc := run([]string{"info", vault}, &out, &errb); rc == exitOK {
				t.Errorf("attack (12): info succeeded with malformed PKEXEC_UID=%q", bad)
			}
		})
	}
}
