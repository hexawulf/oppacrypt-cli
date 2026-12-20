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

	// Both SUDO_UID and PKEXEC_UID set: refuse.
	if _, err := invokingUser(0, 0, makeEnv(map[string]string{"SUDO_UID": curUIDStr, "PKEXEC_UID": curUIDStr})); err == nil {
		t.Error("accepted both SUDO_UID and PKEXEC_UID")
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
