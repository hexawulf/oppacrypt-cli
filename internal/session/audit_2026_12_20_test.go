package session

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regressions from the audit of v0.6.0. Each one failed on that version.

func TestToolIgnoresCallerPath(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "mount")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho FAKE\n"), 0o755); err != nil { //nolint:gosec // G306: has to be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	out, err := tool(nil, "mount", "--version")
	if err != nil || strings.Contains(out, "FAKE") {
		t.Fatalf("tool() used the caller's PATH: %q, %v", out, err)
	}
}

func TestListReportsUnreadableStateDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every directory")
	}
	useTempStateDir(t)
	if err := os.Chmod(StateDir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(StateDir, 0o700) }) //nolint:gosec // G302: a directory
	if all, err := List(); err == nil {
		t.Fatalf("an unreadable state directory looks like no open vault: %v", all)
	}
}

// Otherwise close could remove the mapping of a create that is running.
func TestFormatMappingIsNoVaultName(t *testing.T) {
	if name := strings.TrimPrefix(formatMapping(), mappingPrefix); CheckName(name) == nil {
		t.Fatalf("a vault can be named %q", name)
	}
}

// Two names of one file must not give two writable devices over the same data.
func TestHardLinkIsNotOpenedTwice(t *testing.T) {
	requireRoot(t)
	useTempStateDir(t)
	own, base := testCallerOwner(t)
	vault, res := makeFormattedTestVault(t, base, "octest-h1.vc", testCallerUID, testCallerGID, 0o600)
	link := filepath.Join(base, "octest-h2.vc")
	if err := os.Link(vault, link); err != nil {
		t.Fatal(err)
	}
	open := func(path string) error {
		_, err := Open(OpenOptions{Vault: path, Header: res.Usable(), Layout: res.Layout, Owner: own})
		return err
	}
	t.Cleanup(func() {
		_, _ = CloseFor("octest-h1", own)
		_, _ = CloseFor("octest-h2", own)
	})
	if err := open(vault); err != nil {
		t.Fatal(err)
	}
	if err := open(link); !errors.Is(err, ErrBusy) {
		t.Fatalf("second open through a hard link: %v, want ErrBusy", err)
	}
}

// The superblock can ask for a kernel panic on errors. Whoever made the vault
// must not decide that.
func TestExt4ErrorBehaviourIsNotTheVaultsChoice(t *testing.T) {
	requireRoot(t)
	for _, mode := range []CallerMode{CallerPkexec, CallerSudo} {
		t.Run(string(mode), func(t *testing.T) {
			useTempStateDir(t)
			own, base := testCallerOwner(t)
			vault, res := makeFormattedTestVault(t, base, "octest-e4.vc", testCallerUID, testCallerGID, 0o600)
			// mkfs.ext4 writes "continue on errors" into the superblock.
			if err := Format(vault, res.Usable(), res.Layout, "ext4", own); err != nil {
				t.Fatal(err)
			}
			own.Mode = mode
			st, err := Open(OpenOptions{Vault: vault, Header: res.Usable(), Layout: res.Layout, Owner: own})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = CloseFor("octest-e4", own) })
			dev, err := filepath.EvalSymlinks("/dev/mapper/" + st.Mapping)
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(filepath.Join("/proc/fs/ext4", filepath.Base(dev), "options"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), "errors=remount-ro") {
				t.Fatalf("ext4 options:\n%s", b)
			}
		})
	}
}
