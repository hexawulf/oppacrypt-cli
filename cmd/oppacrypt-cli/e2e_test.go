package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Black-box E2E tests: they run the compiled oppacrypt-cli binary as a subprocess,
// rootless, against throwaway vaults in t.TempDir(). Set OPPACRYPT_BIN to run
// the same suite against a downloaded release binary (the "live" check):
//
//	OPPACRYPT_BIN=./dist/oppacrypt-cli-linux-arm64 go test -run TestE2E -v ./cmd/oppacrypt-cli
//
// The CLI contract is frozen: command names, flags, exit codes (docs/GUIDE.md "Exit
// codes"), the first line of `oppacrypt-cli version` and `status --quiet` exiting
// 4 when a vault is open (a backup cron depends on it).

const fixtureRel = "../../testdata/ref-aes-sha512.vc"
const fixturePass = "ironykeys-test-vector"

// e2eBin returns the binary under test: OPPACRYPT_BIN when set, otherwise a
// fresh build of this package.
func e2eBin(t *testing.T) string {
	t.Helper()
	if b := os.Getenv("OPPACRYPT_BIN"); b != "" {
		if _, err := os.Stat(b); err != nil {
			t.Fatalf("OPPACRYPT_BIN=%s: %v", b, err)
		}
		return b
	}
	bin := filepath.Join(t.TempDir(), "oppacrypt-cli")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// runBin runs the binary with args. stdin (when non-empty) becomes fd 0, so
// --password-fd 0 can be exercised. extra, when non-nil, is passed as fd 3.
func runBin(t *testing.T, bin, stdin string, extra *os.File, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if extra != nil {
		cmd.ExtraFiles = []*os.File{extra} // becomes fd 3 in the child
	}
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	rc := 0
	if ee, ok := err.(*exec.ExitError); ok {
		rc = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run %v: %v", args, err)
	}
	return rc, out.String(), errb.String()
}

func TestE2EVersionAndHelp(t *testing.T) {
	bin := e2eBin(t)
	rc, out, _ := runBin(t, bin, "", nil, "version")
	if rc != 0 {
		t.Fatalf("version rc=%d", rc)
	}
	first := strings.SplitN(strings.TrimSpace(out), "\n", 2)[0]
	if !regexp.MustCompile(`^oppacrypt-cli \d+\.\d+\.\d+$`).MatchString(first) {
		t.Errorf("version first line %q, want 'oppacrypt-cli X.Y.Z'", first)
	}
	rc, out, _ = runBin(t, bin, "", nil, "help")
	if rc != 0 || !strings.Contains(out, "Usage:") {
		t.Errorf("help rc=%d, contains Usage: %v", rc, strings.Contains(out, "Usage:"))
	}
	rc, _, _ = runBin(t, bin, "", nil, "frobnicate")
	if rc != 2 {
		t.Errorf("unknown command rc=%d, want 2", rc)
	}
	rc, _, _ = runBin(t, bin, "", nil, "verify") // missing argument
	if rc != 2 {
		t.Errorf("verify without vault rc=%d, want 2", rc)
	}
}

func TestE2EInfoVerifyFixture(t *testing.T) {
	bin := e2eBin(t)
	vault := filepath.Join(t.TempDir(), "ref.vc")
	b, err := os.ReadFile(fixtureRel)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vault, b, 0o600); err != nil {
		t.Fatal(err)
	}
	rc, out, _ := runBin(t, bin, "", nil, "info", vault)
	if rc != 0 || !strings.Contains(out, "Data area:") {
		t.Errorf("info rc=%d out=%q", rc, out)
	}
	rc, out, _ = runBin(t, bin, fixturePass+"\n", nil, "verify", vault, "--password-fd", "0")
	if rc != 0 || !strings.Contains(out, "Primary header: OK") || !strings.Contains(out, "Backup header:  OK") {
		t.Errorf("verify rc=%d out=%q", rc, out)
	}
	rc, _, _ = runBin(t, bin, "not-the-password\n", nil, "verify", vault, "--password-fd", "0")
	if rc != 3 {
		t.Errorf("wrong password rc=%d, want 3", rc)
	}
}

func TestE2ECreateVerifyPasswdHeaderRestore(t *testing.T) {
	bin := e2eBin(t)
	vault := filepath.Join(t.TempDir(), "e2e.vc")

	// create --fs none needs no root.
	rc, _, errStr := runBin(t, bin, "e2e-pass-1\n", nil, "create", vault, "--size", "4M", "--fs", "none", "--pim", "1", "--password-fd", "0")
	if rc != 0 {
		t.Fatalf("create rc=%d err=%s", rc, errStr)
	}
	fi, err := os.Stat(vault)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("created vault mode %v, want 0600", fi.Mode().Perm())
	}
	// create never overwrites.
	if rc, _, _ := runBin(t, bin, "x\n", nil, "create", vault, "--size", "4M", "--fs", "none", "--pim", "1", "--password-fd", "0"); rc != 1 {
		t.Errorf("create onto existing path rc=%d, want 1", rc)
	}

	rc, _, _ = runBin(t, bin, "e2e-pass-1\n", nil, "verify", vault, "--pim", "1", "--password-fd", "0")
	if rc != 0 {
		t.Errorf("verify after create rc=%d, want 0", rc)
	}

	// passwd: wrong old password exits 3, dry-run writes nothing, real change works.
	if rc, _, _ := runBin(t, bin, "wrong\ne2e-pass-2\n", nil, "passwd", vault, "--pim", "1", "--password-fd", "0"); rc != 3 {
		t.Errorf("passwd wrong old rc=%d, want 3", rc)
	}
	if rc, out, _ := runBin(t, bin, "e2e-pass-1\ne2e-pass-2\n", nil, "passwd", vault, "--pim", "1", "--dry-run", "--password-fd", "0"); rc != 0 || !strings.Contains(out, "Dry run") {
		t.Errorf("passwd dry-run rc=%d out=%q", rc, out)
	}
	if rc, _, _ := runBin(t, bin, "e2e-pass-1\n", nil, "verify", vault, "--pim", "1", "--password-fd", "0"); rc != 0 {
		t.Error("dry-run changed the password")
	}
	if rc, _, errStr := runBin(t, bin, "e2e-pass-1\ne2e-pass-2\n", nil, "passwd", vault, "--pim", "1", "--password-fd", "0"); rc != 0 {
		t.Fatalf("passwd rc=%d err=%s", rc, errStr)
	}
	if rc, _, _ := runBin(t, bin, "e2e-pass-1\n", nil, "verify", vault, "--pim", "1", "--password-fd", "0"); rc != 3 {
		t.Errorf("old password still accepted rc=%d, want 3", rc)
	}
	if rc, _, _ := runBin(t, bin, "e2e-pass-2\n", nil, "verify", vault, "--pim", "1", "--password-fd", "0"); rc != 0 {
		t.Error("new password rejected")
	}

	// Corrupt the primary header: verify exits 6, header-restore repairs it.
	f, err := os.OpenFile(vault, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 512), 0); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if rc, _, _ := runBin(t, bin, "e2e-pass-2\n", nil, "verify", vault, "--pim", "1", "--password-fd", "0"); rc != 6 {
		t.Errorf("verify with damaged primary rc=%d, want 6", rc)
	}
	if rc, _, errStr := runBin(t, bin, "e2e-pass-2\n", nil, "header-restore", vault, "--pim", "1", "--password-fd", "0"); rc != 0 {
		t.Fatalf("header-restore rc=%d err=%s", rc, errStr)
	}
	if rc, _, _ := runBin(t, bin, "e2e-pass-2\n", nil, "verify", vault, "--pim", "1", "--password-fd", "0"); rc != 0 {
		t.Error("verify after header-restore rc != 0")
	}
}

func TestE2EStatusAndPasswordFD(t *testing.T) {
	bin := e2eBin(t)
	vault := filepath.Join(t.TempDir(), "closed.vc")
	b, _ := os.ReadFile(fixtureRel)
	if err := os.WriteFile(vault, b, 0o600); err != nil {
		t.Fatal(err)
	}

	// status on a closed vault: exit 0; --quiet on a closed vault: exit 0.
	rc, out, _ := runBin(t, bin, "", nil, "status", vault)
	if rc != 0 || !strings.Contains(out, "is closed.") {
		t.Errorf("status closed rc=%d out=%q", rc, out)
	}
	if rc, _, _ := runBin(t, bin, "", nil, "status", "--quiet", vault); rc != 0 {
		t.Errorf("status --quiet closed rc=%d, want 0", rc)
	}

	// --password-fd must refuse a /proc or /sys file (sudo fd-reuse bug class):
	// pass /proc/self/status as fd 3 and demand it be rejected.
	proc, err := os.Open("/proc/self/status")
	if err != nil {
		t.Skip("no /proc/self/status")
	}
	defer func() { _ = proc.Close() }()
	rc, _, errStr := runBin(t, bin, "", proc, "verify", vault, "--password-fd", "3")
	if rc == 0 || !strings.Contains(errStr, "was not passed") {
		t.Errorf("--password-fd 3 on /proc/self/status rc=%d err=%q, want refusal", rc, errStr)
	}
	// A closed descriptor is refused too.
	if rc, _, _ := runBin(t, bin, "", nil, "verify", vault, "--password-fd", "987654"); rc == 0 {
		t.Error("closed fd 987654 accepted")
	}
}
