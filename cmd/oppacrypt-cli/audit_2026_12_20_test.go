package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hexawulf/oppacrypt-cli/internal/session"
)

// Regressions from the audit of v0.6.0. Each one failed on that version.

// The user must be able to read the state, or status says nothing is open.
func TestSudoUmaskDoesNotHideOpenVaults(t *testing.T) {
	requireRootCLI(t)
	base, _ := setupPkexecEnv(t)
	_ = os.Unsetenv("PKEXEC_UID")
	t.Setenv("SUDO_UID", "1000")
	session.StateDir = filepath.Join(session.StateDir, "state")
	vault := filepath.Join(base, "octest-um.vc")
	makeCLITestVault(t, vault, attackCallerUID, attackCallerGID, 0o600)
	pw := filepath.Join(base, "pw")
	if err := os.WriteFile(pw, []byte(attackPass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(pw)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	defer syscall.Umask(syscall.Umask(0o077))
	var out, errw bytes.Buffer
	if rc := run([]string{"open", vault, filepath.Join(base, "mnt"), "--pim", "1", "--password-fd", fmt.Sprint(f.Fd())}, &out, &errw); rc != exitOK {
		t.Fatalf("open: %d %s", rc, errw.String())
	}
	defer run([]string{"close", "octest-um"}, &out, &errw)
	for path, want := range map[string]os.FileMode{session.StateDir: 0o755, filepath.Join(session.StateDir, "octest-um.json"): 0o644} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s has mode %o, want %o", path, fi.Mode().Perm(), want)
		}
	}
}

// Ctrl-C reaches the whole process group. It must not leave the decrypted
// device behind, where status does not show it.
func TestCtrlCLeavesNoMapping(t *testing.T) {
	requireRootCLI(t)
	bin := e2eBin(t)
	vault := filepath.Join(t.TempDir(), "octest-int.vc")
	cmd := exec.Command(bin, "create", vault, "--size", "16M", "--pim", "1", "--password-fd", "0")
	cmd.Stdin = strings.NewReader(attackPass + "\n")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	mapping := func() string {
		m, _ := filepath.Glob(fmt.Sprintf("/dev/mapper/oppacrypt-*format-%d", cmd.Process.Pid))
		return strings.Join(m, " ")
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait() // it may end by the signal
		close(done)
	}()
	seen := false
	for deadline := time.Now().Add(30 * time.Second); !seen && time.Now().Before(deadline); {
		seen = mapping() != ""
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
	<-done
	if !seen {
		t.Fatal("the mapping never appeared, nothing was tested")
	}
	if left := mapping(); left != "" {
		loops, _ := exec.Command("losetup", "-j", vault, "-n", "-O", "NAME").Output()
		_ = exec.Command("dmsetup", "remove", "--retry", filepath.Base(left)).Run()
		for _, l := range strings.Fields(string(loops)) {
			_ = exec.Command("losetup", "-d", l).Run()
		}
		t.Fatalf("Ctrl-C left %s", left)
	}
}
