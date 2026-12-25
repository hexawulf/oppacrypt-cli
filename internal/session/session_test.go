package session

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCheckNameAndNameFor(t *testing.T) {
	for _, good := range []string{"a", "MyKeys", "vault_1-2"} {
		if err := CheckName(good); err != nil {
			t.Errorf("CheckName(%q) = %v", good, err)
		}
	}
	for _, bad := range []string{"", "-lead", "_lead", "../etc", "a/b", "a b"} {
		if err := CheckName(bad); err == nil {
			t.Errorf("CheckName(%q) accepted", bad)
		}
	}
	if got, err := NameFor("/home/you/vaults/MyKeys.vc"); err != nil || got != "MyKeys" {
		t.Errorf("NameFor = %q, %v", got, err)
	}
	if _, err := NameFor("/home/you/vaults/.vc"); err == nil {
		t.Error("NameFor accepted empty base")
	}
}

func TestUnescape(t *testing.T) {
	if got := unescape(`/mnt/my\040vault\134dir`); got != `/mnt/my vault\dir` {
		t.Errorf("unescape = %q", got)
	}
	if got := unescape(`/mnt/plain`); got != `/mnt/plain` {
		t.Errorf("unescape plain = %q", got)
	}
}

func TestListRejectsInvalidName(t *testing.T) {
	old := StateDir
	StateDir = t.TempDir()
	defer func() { StateDir = old }()

	st := &State{Name: "valid_vault", Vault: "/tmp/v.vc", Mapping: "oppacrypt-valid_vault", Mountpoint: "/tmp/m"}
	if err := writeState(st); err != nil {
		t.Fatal(err)
	}
	got, err := List()
	if err != nil || len(got) != 1 || got[0].Name != "valid_vault" {
		t.Fatalf("List() = %+v, %v", got, err)
	}

	// A tampered state file with a path-traversal Name must be rejected.
	bad := filepath.Join(StateDir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"name":"../escape","vault":"/tmp/v.vc"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := List(); err == nil {
		t.Error("List() accepted invalid state name")
	}
}

func TestPrepareMountpointRejectsFileAncestor(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "notadir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var undo []func()
	if _, err := prepareMountpoint(filepath.Join(file, "sub", "mnt"), Owner{UID: os.Getuid(), GID: os.Getgid()}, &undo); err == nil {
		t.Error("prepareMountpoint accepted file ancestor")
	}
}

func TestInvokingUserModesAndErrors(t *testing.T) {
	curUID := os.Getuid()
	curUIDStr := strconv.Itoa(curUID)

	makeEnv := func(vals map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := vals[k]
			return v, ok
		}
	}

	// Non-root ignores SUDO_UID and PKEXEC_UID and reports direct.
	own, err := invokingUser(curUID, curUID, makeEnv(map[string]string{"SUDO_UID": "0", "PKEXEC_UID": "0"}))
	if curUID != 0 {
		if err != nil || own.Mode != CallerDirect || own.UID != curUID {
			t.Fatalf("non-root invokingUser = %+v, %v", own, err)
		}
	}

	// Root with neither env var reports direct root.
	own, err = invokingUser(0, 0, makeEnv(nil))
	if err != nil || own.Mode != CallerDirect || own.UID != 0 {
		t.Fatalf("root direct = %+v, %v", own, err)
	}

	// Root with SUDO_UID reports sudo.
	own, err = invokingUser(0, 0, makeEnv(map[string]string{"SUDO_UID": curUIDStr}))
	if err != nil || own.Mode != CallerSudo || own.UID != curUID || own.Home == "" {
		t.Fatalf("root sudo = %+v, %v", own, err)
	}

	// Root with PKEXEC_UID reports pkexec.
	own, err = invokingUser(0, 0, makeEnv(map[string]string{"PKEXEC_UID": curUIDStr}))
	if err != nil || own.Mode != CallerPkexec || own.UID != curUID || own.Home == "" {
		t.Fatalf("root pkexec = %+v, %v", own, err)
	}

	// pkexec of polkit 128 sets SUDO_UID too. The same user in both is pkexec,
	// the mode with the fewest rights.
	own, err = invokingUser(0, 0, makeEnv(map[string]string{"SUDO_UID": curUIDStr, "PKEXEC_UID": curUIDStr}))
	if err != nil || own.Mode != CallerPkexec || own.UID != curUID {
		t.Errorf("pkexec with a matching SUDO_UID = %+v, %v", own, err)
	}

	// Two different or malformed callers: refuse.
	for _, sudo := range []string{strconv.Itoa(curUID + 1), "", "abc", "0" + curUIDStr + "x"} {
		if own, err := invokingUser(0, 0, makeEnv(map[string]string{"SUDO_UID": sudo, "PKEXEC_UID": curUIDStr})); err == nil {
			t.Errorf("accepted SUDO_UID=%q with PKEXEC_UID=%s: %+v", sudo, curUIDStr, own)
		}
	}

	// Malformed UID values: refuse.
	for _, bad := range []string{"", "-1", "+1000", "abc", "1000 ", " 1000", "99999999999999999999", "4294967294"} {
		if _, err := invokingUser(0, 0, makeEnv(map[string]string{"PKEXEC_UID": bad})); err == nil {
			t.Errorf("PKEXEC_UID=%q accepted", bad)
		}
		if _, err := invokingUser(0, 0, makeEnv(map[string]string{"SUDO_UID": bad})); err == nil {
			t.Errorf("SUDO_UID=%q accepted", bad)
		}
	}
}

func TestStateUIDCompatibilityAndPkexecMissingUID(t *testing.T) {
	old := StateDir
	StateDir = t.TempDir()
	defer func() { StateDir = old }()

	// v0.5.0 state file without uid field must remain readable.
	legacy := `{"name":"legacy","vault":"/tmp/legacy.vc","loop":"/dev/loop99","mapping":"oppacrypt-legacy","mountpoint":"/tmp/m","fs":"exfat","read_only":false,"created_mountpoint":false,"opened":"2026-12-20T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(StateDir, "legacy.json"), []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	all, err := List()
	if err != nil || len(all) != 1 || all[0].UID != nil {
		t.Fatalf("List() legacy = %+v, %v", all, err)
	}

	// pkexec close on a legacy state file without uid must refuse and name the sudo command.
	_, err = CloseFor("legacy", Owner{UID: 1000, GID: 1000, Mode: CallerPkexec})
	if err == nil || !strings.Contains(err.Error(), "sudo oppacrypt-cli close legacy") {
		t.Fatalf("CloseFor legacy under pkexec = %v, want sudo command hint", err)
	}

	// State with uid round-trips cleanly.
	uid := 1000
	st := &State{Name: "withuid", Vault: "/tmp/u.vc", Mapping: "oppacrypt-withuid", Mountpoint: "/tmp/u", UID: &uid}
	if err := writeState(st); err != nil {
		t.Fatal(err)
	}
	found, err := Find("withuid")
	if err != nil || found.UID == nil || *found.UID != 1000 {
		t.Fatalf("Find(withuid) = %+v, %v", found, err)
	}
}

func TestRootlessPkexecFSHelpers(t *testing.T) {
	own := Owner{UID: os.Getuid(), GID: os.Getgid(), Home: t.TempDir(), Mode: CallerPkexec}

	// InvokingUser works rootless.
	if _, err := InvokingUser(); err != nil {
		t.Errorf("InvokingUser: %v", err)
	}

	// OpenVaultForCaller: relative path, symlink, dir, and valid regular file.
	if _, _, err := OpenVaultForCaller("relative.vc", true, own); err == nil {
		t.Error("OpenVaultForCaller accepted relative path")
	}
	dir := t.TempDir()
	reg := filepath.Join(dir, "ok.vc")
	if err := os.WriteFile(reg, make([]byte, 4<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	f, canon, err := OpenVaultForCaller(reg, true, own)
	if err != nil {
		t.Fatalf("OpenVaultForCaller valid: %v", err)
	}
	_ = f.Close()
	if canon == "" {
		t.Error("expected canonical path")
	}
	sym := filepath.Join(dir, "sym.vc")
	if err := os.Symlink(reg, sym); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenVaultForCaller(sym, true, own); err == nil {
		t.Error("OpenVaultForCaller accepted symlink")
	}
	if _, _, err := OpenVaultForCaller(dir, true, own); err == nil {
		t.Error("OpenVaultForCaller accepted directory")
	}

	// CheckCreateForCaller & CreateVaultForCaller: valid, existing, symlinked parent, relative.
	if _, err := CheckCreateForCaller("rel.vc", 4<<20, own); err == nil {
		t.Error("CheckCreateForCaller accepted relative path")
	}
	if _, err := CheckCreateForCaller(reg, 4<<20, own); err == nil {
		t.Error("CheckCreateForCaller accepted existing file")
	}
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckCreateForCaller(filepath.Join(linkDir, "new.vc"), 4<<20, own); err == nil {
		t.Error("CheckCreateForCaller accepted symlinked parent")
	}
	target := filepath.Join(dir, "created.vc")
	if _, err := CheckCreateForCaller(target, 4<<20, own); err != nil {
		t.Fatalf("CheckCreateForCaller valid: %v", err)
	}
	cf, _, removeFn, closeParent, err := CreateVaultForCaller(target, 4<<20, own)
	if err != nil {
		t.Fatalf("CreateVaultForCaller: %v", err)
	}
	_ = cf.Close()
	removeFn()
	closeParent()
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("removeFn did not remove created file: %v", err)
	}

	// prepareMountpointStrict rootless: creates ~/Oppacrypt/<name>, rejects non-empty & symlink.
	var undo []func()
	mpFD, mpPath, created, err := prepareMountpointStrict("myvault", own, &undo)
	if err != nil {
		t.Fatalf("prepareMountpointStrict: %v", err)
	}
	_ = closeFD(mpFD)
	if !created || !strings.HasSuffix(mpPath, "/Oppacrypt/myvault") {
		t.Errorf("unexpected mp: created=%v path=%q", created, mpPath)
	}
	// Non-empty directory must be rejected.
	if err := os.WriteFile(filepath.Join(mpPath, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fd2, _, _, err := prepareMountpointStrict("myvault", own, &undo); err == nil {
		_ = closeFD(fd2)
		t.Error("prepareMountpointStrict accepted non-empty mountpoint")
	}
	// Symlinked leaf must be rejected.
	symLeaf := filepath.Join(own.Home, "Oppacrypt", "symleaf")
	if err := os.Symlink(dir, symLeaf); err != nil {
		t.Fatal(err)
	}
	if fd3, _, _, err := prepareMountpointStrict("symleaf", own, &undo); err == nil {
		_ = closeFD(fd3)
		t.Error("prepareMountpointStrict accepted symlinked leaf")
	}

	// Auxiliary helpers: buildDMTable, LoopFor, mounted, unmountDevice, loopBacksVault, Live.
	tbl := buildDMTable(7680, make([]byte, 64), "/dev/loop0")
	if !strings.Contains(string(tbl), "aes-xts-plain64") {
		t.Errorf("unexpected dm table: %q", string(tbl))
	}
	if loop, err := LoopFor(reg); err != nil || loop != "" {
		t.Errorf("LoopFor closed = %q, %v", loop, err)
	}
	if mounted(dir) {
		t.Error("temp dir reported as mounted")
	}
	if err := unmountDevice("/dev/null", dir); err != nil {
		t.Errorf("unmountDevice on a device that is not mounted: %v", err)
	}
	if err := unmountDevice("/dev/does-not-exist", dir); err == nil {
		t.Error("unmountDevice accepted a missing device")
	}
	if loopBacksVault(&State{Mapping: "oppacrypt-none"}) || loopBacksVault(&State{Mapping: "oppacrypt-none", Loop: "/dev/loop9999"}) {
		t.Error("loopBacksVault claimed a loop device that is not there")
	}
	st := &State{Mapping: "oppacrypt-definitely-nonexistent-mapping"}
	if st.Live() {
		t.Error("nonexistent mapping reported live")
	}
	oldStateDir := StateDir
	StateDir = t.TempDir()
	defer func() { StateDir = oldStateDir }()
	if _, err := Close("missing"); err == nil {
		t.Error("Close(missing) succeeded")
	}
}
