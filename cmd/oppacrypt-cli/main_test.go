package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hexawulf/oppacrypt-cli/internal/session"
	"github.com/hexawulf/oppacrypt-cli/internal/volume"
)

func TestCheckPasswordFD(t *testing.T) {
	// A pipe is what a caller hands over.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	defer func() { _ = w.Close() }()
	if err := checkPasswordFD(int(r.Fd())); err != nil {
		t.Errorf("pipe rejected: %v", err)
	}
	// An ordinary file is fine too (shell here-strings use one).
	f, err := os.CreateTemp(t.TempDir(), "pw")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := checkPasswordFD(int(f.Fd())); err != nil {
		t.Errorf("regular file rejected: %v", err)
	}
	// Kernel files are what a reused descriptor points at under sudo.
	for _, p := range []string{"/proc/self/status", "/sys/kernel/mm/transparent_hugepage/enabled"} {
		k, err := os.Open(p)
		if err != nil {
			continue
		}
		if err := checkPasswordFD(int(k.Fd())); err == nil {
			t.Errorf("%s accepted as a password source", p)
		}
		_ = k.Close()
	}
	// Devices and closed descriptors.
	if n, err := os.Open("/dev/null"); err == nil {
		if err := checkPasswordFD(int(n.Fd())); err == nil {
			t.Error("/dev/null accepted")
		}
		_ = n.Close()
	}
	if err := checkPasswordFD(987654); err == nil {
		t.Error("closed descriptor accepted")
	}
}

func TestOpenCreated(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.vc")
	if err := os.WriteFile(good, make([]byte, 4<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openCreated(good, 4<<20)
	if err != nil {
		t.Fatalf("regular file of the right size rejected: %v", err)
	}
	_ = f.Close()
	if _, err := openCreated(good, 8<<20); err == nil {
		t.Error("wrong size accepted")
	}
	// A symlink swapped in a writable directory must be refused (IK-02).
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, make([]byte, 4<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.vc")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := openCreated(link, 4<<20); err == nil {
		t.Error("symlink accepted as the created vault")
	}
	if _, err := openCreated(filepath.Join(dir, "missing.vc"), 4<<20); err == nil {
		t.Error("missing file accepted")
	}
}

func TestParseSize(t *testing.T) {
	good := map[string]int64{"4096K": 4 << 20, "256M": 256 << 20, "1G": 1 << 30, "8388608": 8 << 20, "16m": 16 << 20}
	for in, want := range good {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "M", "-1M", "0", "1.5G", "lots", "99999999999G", "1T"} {
		if _, err := parseSize(in); err == nil {
			t.Errorf("parseSize(%q) accepted", in)
		}
	}
}

func runWithFD(t *testing.T, input string, args ...string) (int, string, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := w.WriteString(input); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	fullArgs := append(append([]string(nil), args...), "--password-fd", fmt.Sprint(r.Fd()))
	rc := run(fullArgs, &out, &errb)
	return rc, out.String(), errb.String()
}

func TestPasswdAndHeaderRestoreCLI(t *testing.T) {
	vault := filepath.Join(t.TempDir(), "cli.vc")
	if rc, _, errStr := runWithFD(t, "pass1\n", "create", vault, "--size", "4M", "--fs", "none", "--pim", "1"); rc != exitOK {
		t.Fatalf("create rc=%d err=%s", rc, errStr)
	}

	// Wrong old password in passwd must fail with exitNoMatch (3).
	if rc, _, _ := runWithFD(t, "wrong\npass2\n", "passwd", vault, "--pim", "1"); rc != exitNoMatch {
		t.Errorf("passwd wrong old password rc=%d, want %d", rc, exitNoMatch)
	}

	// Dry-run passwd changes nothing.
	if rc, out, errStr := runWithFD(t, "pass1\npass2\n", "passwd", vault, "--pim", "1", "--new-pim", "2", "--dry-run"); rc != exitOK || !strings.Contains(out, "Dry run") {
		t.Fatalf("passwd dry-run rc=%d out=%q err=%q", rc, out, errStr)
	}
	if rc, _, _ := runWithFD(t, "pass1\n", "verify", vault, "--pim", "1"); rc != exitOK {
		t.Errorf("verify with pass1 after dry-run rc=%d, want 0", rc)
	}

	// Real passwd changes password and PIM.
	if rc, _, errStr := runWithFD(t, "pass1\npass2\n", "passwd", vault, "--pim", "1", "--new-pim", "2"); rc != exitOK {
		t.Fatalf("passwd rc=%d err=%s", rc, errStr)
	}
	if rc, _, _ := runWithFD(t, "pass1\n", "verify", vault, "--pim", "1"); rc != exitNoMatch {
		t.Errorf("old password still accepted: rc=%d", rc)
	}
	if rc, _, errStr := runWithFD(t, "pass2\n", "verify", vault, "--pim", "2"); rc != exitOK {
		t.Fatalf("new password rejected: rc=%d err=%s", rc, errStr)
	}

	// header-restore when both headers are OK is a no-op (exit 0).
	if rc, out, _ := runWithFD(t, "pass2\n", "header-restore", vault, "--pim", "2"); rc != exitOK || !strings.Contains(out, "already OK") {
		t.Errorf("header-restore on healthy vault: rc=%d out=%q", rc, out)
	}

	// Damage primary header -> verify exits 6 -> header-restore repairs it -> verify exits 0.
	f, err := os.OpenFile(vault, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 512), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if rc, _, _ := runWithFD(t, "pass2\n", "verify", vault, "--pim", "2"); rc != exitOneHeaderOK {
		t.Fatalf("verify with damaged primary: rc=%d, want %d", rc, exitOneHeaderOK)
	}
	if rc, _, errStr := runWithFD(t, "pass2\n", "header-restore", vault, "--pim", "2"); rc != exitOK {
		t.Fatalf("header-restore primary: rc=%d err=%s", rc, errStr)
	}
	if rc, _, _ := runWithFD(t, "pass2\n", "verify", vault, "--pim", "2"); rc != exitOK {
		t.Fatalf("verify after primary restore: rc=%d, want 0", rc)
	}

	// Damage backup header -> header-restore repairs it -> verify exits 0.
	f, err = os.OpenFile(vault, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 512), 4<<20-volume.DataOffset); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if rc, _, errStr := runWithFD(t, "pass2\n", "header-restore", vault, "--pim", "2"); rc != exitOK {
		t.Fatalf("header-restore backup: rc=%d err=%s", rc, errStr)
	}
	if rc, _, _ := runWithFD(t, "pass2\n", "verify", vault, "--pim", "2"); rc != exitOK {
		t.Fatalf("verify after backup restore: rc=%d, want 0", rc)
	}
}

func TestStatusJSON(t *testing.T) {
	oldStateDir := session.StateDir
	session.StateDir = t.TempDir()
	defer func() { session.StateDir = oldStateDir }()

	dir := t.TempDir()
	closedVault := filepath.Join(dir, "closed.vc")
	if err := os.WriteFile(closedVault, make([]byte, 4<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	missingVault := filepath.Join(dir, "missing.vc")
	unreadableVault := filepath.Join(dir, "unreadable.vc")
	if err := os.WriteFile(unreadableVault, make([]byte, 4<<20), 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(unreadableVault, 0o600) }()
	dirNotFile := filepath.Join(dir, "subdir.vc")
	if err := os.Mkdir(dirNotFile, 0o700); err != nil {
		t.Fatal(err)
	}

	// --json and --quiet together is a usage error.
	var out, errb bytes.Buffer
	if rc := run([]string{"status", "--json", "--quiet", closedVault}, &out, &errb); rc != exitUsage {
		t.Fatalf("status --json --quiet rc=%d, want %d", rc, exitUsage)
	}

	// Empty state, no vault args.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"status", "--json"}, &out, &errb); rc != exitOK {
		t.Fatalf("status --json rc=%d err=%s", rc, errb.String())
	}
	var res struct {
		Schema  int             `json:"schema"`
		Version string          `json:"version"`
		Open    []session.State `json:"open"`
		Vaults  []struct {
			Path  string `json:"path"`
			State string `json:"state"`
			Name  string `json:"name"`
		} `json:"vaults"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal: %v\nout=%s", err, out.String())
	}
	if res.Schema != 1 || res.Version != version || res.Open == nil || len(res.Open) != 0 || res.Vaults == nil || len(res.Vaults) != 0 {
		t.Fatalf("unexpected empty json: %+v (raw: %s)", res, out.String())
	}

	// Multiple vault paths: closed, missing, unreadable (or dir when root).
	out.Reset()
	errb.Reset()
	rc := run([]string{"status", "--json", closedVault, missingVault, unreadableVault, dirNotFile}, &out, &errb)
	if rc != exitOK {
		t.Fatalf("status --json multi rc=%d err=%s", rc, errb.String())
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal multi: %v", err)
	}
	if len(res.Vaults) != 4 {
		t.Fatalf("len(vaults) = %d, want 4", len(res.Vaults))
	}
	if res.Vaults[0].State != "closed" || res.Vaults[0].Name != "closed" {
		t.Errorf("vault[0] = %+v, want closed", res.Vaults[0])
	}
	if res.Vaults[1].State != "missing" || res.Vaults[1].Name != "missing" {
		t.Errorf("vault[1] = %+v, want missing", res.Vaults[1])
	}
	if os.Geteuid() != 0 && res.Vaults[2].State != "unreadable" {
		t.Errorf("vault[2] = %+v, want unreadable", res.Vaults[2])
	}
	if res.Vaults[3].State != "unreadable" {
		t.Errorf("vault[3] (dir) = %+v, want unreadable", res.Vaults[3])
	}
}

func TestRootlessCLICommands(t *testing.T) {
	oldStateDir := session.StateDir
	session.StateDir = t.TempDir()
	defer func() { session.StateDir = oldStateDir }()

	var out, errb bytes.Buffer
	if rc := run(nil, &out, &errb); rc != exitUsage {
		t.Errorf("no args rc=%d", rc)
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"version"}, &out, &errb); rc != exitOK || !strings.Contains(out.String(), version) {
		t.Errorf("version rc=%d out=%q", rc, out.String())
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"help"}, &out, &errb); rc != exitOK || !strings.Contains(out.String(), "Usage:") {
		t.Errorf("help rc=%d", rc)
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"unknown"}, &out, &errb); rc != exitUsage {
		t.Errorf("unknown rc=%d", rc)
	}

	// cmdInfo on valid file and missing file.
	dir := t.TempDir()
	vault := filepath.Join(dir, "info.vc")
	if err := os.WriteFile(vault, make([]byte, 4<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"info", vault}, &out, &errb); rc != exitOK || !strings.Contains(out.String(), "Data area:") {
		t.Errorf("info rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"info", filepath.Join(dir, "nope.vc")}, &out, &errb); rc != exitError {
		t.Errorf("info missing rc=%d", rc)
	}

	// cmdCreate dry-run & flag validation.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"create", "--dry-run", "--size", "4M", "--fs", "exfat", filepath.Join(dir, "new.vc")}, &out, &errb); rc != exitOK || !strings.Contains(out.String(), "Dry run") {
		t.Errorf("create dry-run rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if rc := run([]string{"create", "--size", "bad", filepath.Join(dir, "new.vc")}, &out, &errb); rc != exitUsage {
		t.Errorf("create bad size rc=%d", rc)
	}
	if rc := run([]string{"create", "--fs", "ntfs", filepath.Join(dir, "new.vc")}, &out, &errb); rc != exitUsage {
		t.Errorf("create bad fs rc=%d", rc)
	}

	// Text status: empty, closed, --quiet closed, and stale record.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"status"}, &out, &errb); rc != exitOK || !strings.Contains(out.String(), "No vaults are open.") {
		t.Errorf("status empty rc=%d out=%q", rc, out.String())
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"status", vault}, &out, &errb); rc != exitOK || !strings.Contains(out.String(), "is closed.") {
		t.Errorf("status closed rc=%d out=%q", rc, out.String())
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"status", "--quiet", vault}, &out, &errb); rc != exitOK || out.Len() != 0 {
		t.Errorf("status --quiet closed rc=%d out=%q", rc, out.String())
	}
	staleJSON := `{"name":"stalev","vault":"/tmp/stalev.vc","loop":"/dev/loop99","mapping":"oppacrypt-stalev","mountpoint":"/tmp/m","fs":"exfat","read_only":true,"created_mountpoint":false,"opened":"2026-12-20T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(session.StateDir, "stalev.json"), []byte(staleJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if rc := run([]string{"status"}, &out, &errb); rc != exitOK || !strings.Contains(out.String(), "stale record") {
		t.Errorf("status stale rc=%d out=%q", rc, out.String())
	}

	// Non-root open/close refuse via needRoot.
	if os.Geteuid() != 0 {
		out.Reset()
		errb.Reset()
		if rc := run([]string{"open", vault}, &out, &errb); rc != exitError || !strings.Contains(errb.String(), "needs root") {
			t.Errorf("non-root open rc=%d err=%q", rc, errb.String())
		}
		out.Reset()
		errb.Reset()
		if rc := run([]string{"close", "stalev"}, &out, &errb); rc != exitError || !strings.Contains(errb.String(), "needs root") {
			t.Errorf("non-root close rc=%d err=%q", rc, errb.String())
		}
		out.Reset()
		errb.Reset()
		if rc := run([]string{"create", "--size", "4M", "--fs", "exfat", filepath.Join(dir, "fmt.vc")}, &out, &errb); rc != exitError {
			t.Errorf("non-root create exfat rc=%d", rc)
		}
	}
}
