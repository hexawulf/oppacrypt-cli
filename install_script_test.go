//go:build linux

package oppacrypt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// installArch mirrors detect_arch in install.sh for the CI runners.
func installArch(t *testing.T) string {
	t.Helper()
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return runtime.GOARCH
	default:
		t.Skipf("install.sh has no release build for %s", runtime.GOARCH)
		return ""
	}
}

// fakeRelease writes a file:// mirror laid out like a GitHub release: a stub
// `oppacrypt-cli-linux-<arch>` that prints its version, and a SHA256SUMS that
// also lists the other assets. reports overrides what the stub prints.
func fakeRelease(t *testing.T, version string, tamper bool, reports string) (baseURL string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "v"+version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if reports == "" {
		reports = "oppacrypt-cli " + version
	}
	asset := "oppacrypt-cli-linux-" + installArch(t)
	stub := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\nversion) echo %q ;;\npolkit-policy) printf '<policyconfig><action id=\"dev.0xwulf.oppacrypt.open\"/></policyconfig>\\n' ;;\nesac\n", reports)
	if err := os.WriteFile(filepath.Join(dir, asset), []byte(stub), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(stub))
	hexSum := hex.EncodeToString(sum[:])
	if tamper {
		hexSum = strings.Repeat("0", 64)
	}
	other := strings.Repeat("1", 64)
	sums := fmt.Sprintf("%s  oppacrypt-cli-linux-other\n%s  %s\n%s  %s-sbom.cdx.json\n", other, hexSum, asset, other, asset)
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	return "file://" + root
}

// shells returns every POSIX shell on this host that install.sh promises to
// run under; `sh` is always first.
func shells(t *testing.T) [][]string {
	t.Helper()
	out := [][]string{{"sh"}}
	for _, s := range []string{"dash", "bash", "zsh"} {
		if _, err := exec.LookPath(s); err == nil {
			out = append(out, []string{s})
		}
	}
	if _, err := exec.LookPath("busybox"); err == nil {
		out = append(out, []string{"busybox", "sh"})
	}
	return out
}

func runInstallEnv(t *testing.T, shell []string, baseURL string, extraEnv []string, args ...string) (string, error) {
	t.Helper()
	argv := append(append(append([]string{}, shell[1:]...), "install.sh"), args...)
	cmd := exec.Command(shell[0], argv...)
	env := append(os.Environ(), "OPPACRYPT_BASE_URL="+baseURL, "NO_COLOR=1",
		"OPPACRYPT_VERSION=", "OPPACRYPT_INSTALL_DIR=", "OPPACRYPT_VERIFY_ATTESTATION=",
		"OPPACRYPT_POLKIT=", "OPPACRYPT_ROOT=")
	env = append(env, extraEnv...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runInstall(t *testing.T, shell []string, baseURL string, args ...string) (string, error) {
	t.Helper()
	return runInstallEnv(t, shell, baseURL, nil, args...)
}

func TestInstallScript(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("install.sh's offline test needs curl (wget cannot read file:// URLs)")
	}
	sh := []string{"sh"}

	t.Run("installs_and_upgrades", func(t *testing.T) {
		for _, shell := range shells(t) {
			t.Run(strings.Join(shell, "_"), func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "bin")
				out, err := runInstall(t, shell, fakeRelease(t, "9.8.7", false, ""), "--version", "v9.8.7", "--dir", dir)
				if err != nil {
					t.Fatalf("install failed: %v\n%s", err, out)
				}
				if !strings.Contains(out, "SHA-256 verified") || !strings.Contains(out, "Installed oppacrypt-cli 9.8.7") {
					t.Errorf("unexpected output:\n%s", out)
				}
				// A user-writable --dir is fine for tests but must be called out.
				if !strings.Contains(out, "writable by you") {
					t.Errorf("no warning about a user-writable install dir:\n%s", out)
				}
				fi, err := os.Stat(filepath.Join(dir, "oppacrypt-cli"))
				if err != nil || fi.Mode().Perm() != 0o755 {
					t.Fatalf("binary missing or not mode 0755: %v %v", err, fi)
				}
				if left, _ := filepath.Glob(filepath.Join(dir, ".oppacrypt-cli.tmp.*")); len(left) != 0 {
					t.Errorf("temp files left behind: %v", left)
				}
				out, err = runInstall(t, shell, fakeRelease(t, "9.8.8", false, ""), "--version=9.8.8", "--dir="+dir)
				if err != nil || !strings.Contains(out, "Upgraded oppacrypt-cli 9.8.7 -> 9.8.8") {
					t.Fatalf("upgrade: %v\n%s", err, out)
				}
			})
		}
	})

	t.Run("checksum_mismatch_installs_nothing", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "bin")
		out, err := runInstall(t, sh, fakeRelease(t, "9.8.7", true, ""), "--version", "9.8.7", "--dir", dir)
		if err == nil || !strings.Contains(out, "checksum mismatch") {
			t.Fatalf("want checksum failure, got err=%v\n%s", err, out)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("install dir was created despite the failed checksum")
		}
	})

	t.Run("wrong_version_binary_installs_nothing", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "bin")
		out, err := runInstall(t, sh, fakeRelease(t, "9.8.7", false, "oppacrypt-cli 1.0.0"), "--version", "9.8.7", "--dir", dir)
		if err == nil || !strings.Contains(out, "reports 'oppacrypt-cli 1.0.0'") {
			t.Fatalf("want version mismatch failure, got err=%v\n%s", err, out)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("install dir was created despite the version mismatch")
		}
	})

	t.Run("missing_release_fails", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "bin")
		out, err := runInstall(t, sh, fakeRelease(t, "9.8.7", false, ""), "--version", "9.9.9", "--dir", dir)
		if err == nil || !strings.Contains(out, "download failed") {
			t.Fatalf("want download failure, got err=%v\n%s", err, out)
		}
	})

	t.Run("dry_run_downloads_nothing", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "bin")
		out, err := runInstall(t, sh, "file:///nonexistent", "--version", "9.8.7", "--dir", dir, "--dry-run")
		if err != nil || !strings.Contains(out, "Dry run") || !strings.Contains(out, "oppacrypt-cli-linux-") {
			t.Fatalf("dry run: %v\n%s", err, out)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("dry run created the install dir")
		}
	})

	t.Run("default_dir_is_usr_local_bin", func(t *testing.T) {
		out, err := runInstall(t, sh, "file:///nonexistent", "--version", "9.8.7", "--dry-run")
		if err != nil || !strings.Contains(out, "Install to:  /usr/local/bin/oppacrypt-cli") {
			t.Fatalf("default dir: %v\n%s", err, out)
		}
	})

	t.Run("rejects_bad_input", func(t *testing.T) {
		for _, args := range [][]string{
			{"--version", "9.8.7/../../evil"},
			{"--version", "1.2"},
			{"--version", "1.2.3.4"},
			{"--version", "9.8.7", "--bogus"},
			{"--version", "9.8.7", "--dir", "relative/bin"},
			{"--version", "9.8.7", "--dir", "/"},
			{"--version"},
			{}, // OPPACRYPT_BASE_URL without --version
		} {
			if out, err := runInstall(t, sh, "file:///nonexistent", append(args, "--dry-run")...); err == nil {
				t.Errorf("%v: want failure, got success\n%s", args, out)
			}
		}
	})

	t.Run("help", func(t *testing.T) {
		out, err := runInstall(t, sh, "", "--help")
		if err != nil || !strings.Contains(out, "OPPACRYPT_VERIFY_ATTESTATION") || !strings.Contains(out, "OPPACRYPT_POLKIT") {
			t.Fatalf("help: %v\n%s", err, out)
		}
	})

	t.Run("polkit_off_by_default", func(t *testing.T) {
		root := t.TempDir()
		out, err := runInstallEnv(t, sh, fakeRelease(t, "9.8.7", false, ""), []string{"OPPACRYPT_ROOT=" + root}, "--version", "9.8.7")
		if err != nil {
			t.Fatalf("install failed: %v\n%s", err, out)
		}
		policyPath := filepath.Join(root, "usr/local/share/polkit-1/actions/dev.0xwulf.oppacrypt.policy")
		if _, err := os.Stat(policyPath); !os.IsNotExist(err) {
			t.Errorf("polkit policy was installed even though OPPACRYPT_POLKIT was not set")
		}
	})

	t.Run("polkit_refuses_non_default_dir", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "custom-bin")
		out, err := runInstallEnv(t, sh, "file:///nonexistent", []string{"OPPACRYPT_POLKIT=1"}, "--version", "9.8.7", "--dir", dir, "--dry-run")
		if err == nil || !strings.Contains(out, "/usr/local/bin") {
			t.Fatalf("want refusal for non-default --dir with OPPACRYPT_POLKIT=1, got err=%v\n%s", err, out)
		}
	})

	t.Run("polkit_dry_run_shows_policy", func(t *testing.T) {
		root := t.TempDir()
		out, err := runInstallEnv(t, sh, "file:///nonexistent", []string{"OPPACRYPT_POLKIT=1", "OPPACRYPT_ROOT=" + root},
			append(pins(strings.Repeat("a", 64)), "--version", "9.8.7", "--dry-run")...)
		if err != nil || !strings.Contains(out, "/usr/local/share/polkit-1/actions/dev.0xwulf.oppacrypt.policy") {
			t.Fatalf("polkit dry-run: err=%v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(root, "usr")); !os.IsNotExist(err) {
			t.Errorf("dry run wrote files under temp root")
		}
	})

	// A passwordless "close" for a binary the user can replace is a root shell.
	t.Run("polkit_needs_root_only_dirs", func(t *testing.T) {
		script, err := os.ReadFile("install.sh")
		if err != nil {
			t.Fatal(err)
		}
		s := string(script)
		start := strings.Index(s, "root_only() {")
		if start < 0 || !strings.Contains(s, `! root_only "$parent"`) {
			t.Fatal("install.sh does not check who can change the install directory")
		}
		fn := s[start : start+strings.Index(s[start:], "\n}\n")+3]
		for _, shell := range shells(t) {
			if shell[0] == "zsh" {
				shell = []string{"zsh", "--emulate", "sh"}
			}
			for dir, want := range map[string]bool{"/": true, "/usr/bin": true, "/tmp": false, "/nonexistent": false, t.TempDir(): false} {
				cmd := exec.Command(shell[0], append(append([]string{}, shell[1:]...), "-c", fn+`root_only "$1"`, "sh", dir)...)
				if got := cmd.Run() == nil; got != want {
					t.Errorf("%v: root_only %s = %v, want %v", shell, dir, got, want)
				}
			}
		}
	})

	t.Run("polkit_installs_mode_644", func(t *testing.T) {
		for _, shell := range shells(t) {
			t.Run(strings.Join(shell, "_"), func(t *testing.T) {
				root := t.TempDir()
				base := fakeRelease(t, "9.8.7", false, "")
				out, err := runInstallEnv(t, shell, base, []string{"OPPACRYPT_POLKIT=1", "OPPACRYPT_ROOT=" + root},
					append(pins(assetSum(t, base, "9.8.7")), "--version", "9.8.7")...)
				if err != nil {
					t.Fatalf("polkit install failed: %v\n%s", err, out)
				}
				if !strings.Contains(out, "Installed polkit policy: /usr/local/share/polkit-1/actions/dev.0xwulf.oppacrypt.policy") {
					t.Errorf("missing polkit success message:\n%s", out)
				}
				policyPath := filepath.Join(root, "usr/local/share/polkit-1/actions/dev.0xwulf.oppacrypt.policy")
				fi, err := os.Stat(policyPath)
				if err != nil || fi.Mode().Perm() != 0o644 {
					t.Fatalf("policy missing or not mode 0644: %v %v", err, fi)
				}
				raw, err := os.ReadFile(policyPath)
				if err != nil || !strings.Contains(string(raw), "dev.0xwulf.oppacrypt.open") {
					t.Fatalf("unexpected policy contents: %v %q", err, string(raw))
				}
				if left, _ := filepath.Glob(filepath.Join(filepath.Dir(policyPath), "*.tmp.*")); len(left) != 0 {
					t.Errorf("policy temp files left behind: %v", left)
				}
			})
		}
	})
}

// assetPath is the binary for this CPU inside a fakeRelease.
func assetPath(t *testing.T, baseURL, version string) string {
	t.Helper()
	return filepath.Join(strings.TrimPrefix(baseURL, "file://"), "v"+version, "oppacrypt-cli-linux-"+installArch(t))
}

func assetSum(t *testing.T, baseURL, version string) string {
	t.Helper()
	raw, err := os.ReadFile(assetPath(t, baseURL, version))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// pins gives the checksum of the binary for this CPU, and one that fits
// nothing for the other CPU, the way one command serves both.
func pins(sum string) []string {
	other := strings.Repeat("f", 64)
	if runtime.GOARCH == "arm64" {
		return []string{"--sha256-amd64", other, "--sha256-arm64", sum}
	}
	return []string{"--sha256-amd64", sum, "--sha256-arm64", other}
}

// swapRelease does what someone with write access to the release can do:
// replace the binary and the SHA256SUMS that vouches for it. The new binary
// leaves a mark when it runs.
func swapRelease(t *testing.T, baseURL, version string) (mark string) {
	t.Helper()
	mark = filepath.Join(t.TempDir(), "ran")
	asset := assetPath(t, baseURL, version)
	evil := fmt.Sprintf("#!/bin/sh\n: >%q\ncase \"$1\" in\nversion) echo 'oppacrypt-cli %s' ;;\npolkit-policy) echo '<policyconfig/>' ;;\nesac\n", mark, version)
	if err := os.WriteFile(asset, []byte(evil), 0o644); err != nil {
		t.Fatal(err)
	}
	line := assetSum(t, baseURL, version) + "  " + filepath.Base(asset) + "\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(asset), "SHA256SUMS"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	return mark
}

// A checksum from outside the release decides what may run as root.
func TestInstallScriptPinnedBinary(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("install.sh's offline test needs curl (wget cannot read file:// URLs)")
	}
	const v = "9.8.7"
	sh := []string{"sh"}
	nothing := func(t *testing.T, root string) {
		t.Helper()
		if left, _ := os.ReadDir(root); len(left) != 0 {
			t.Errorf("something was installed: %v", left)
		}
	}

	t.Run("swapped_release_never_runs", func(t *testing.T) {
		for _, shell := range shells(t) {
			t.Run(strings.Join(shell, "_"), func(t *testing.T) {
				base := fakeRelease(t, v, false, "")
				good := assetSum(t, base, v)
				mark := swapRelease(t, base, v)
				root := t.TempDir()
				out, err := runInstallEnv(t, shell, base, []string{"OPPACRYPT_POLKIT=1", "OPPACRYPT_ROOT=" + root},
					append(pins(good), "--version", v)...)
				if err == nil || !strings.Contains(out, "is not the expected binary") {
					t.Errorf("want refusal of the swapped binary, got err=%v\n%s", err, out)
				}
				if _, err := os.Stat(mark); !os.IsNotExist(err) {
					t.Error("the swapped binary ran")
				}
				nothing(t, root)
			})
		}
	})

	t.Run("matching_binary_installs", func(t *testing.T) {
		for _, shell := range shells(t) {
			base := fakeRelease(t, v, false, "")
			dir := filepath.Join(t.TempDir(), "bin")
			sum := strings.ToUpper(assetSum(t, base, v)) // some tools print capitals
			args := []string{"--version", v, "--dir", dir, "--sha256-" + installArch(t) + "=" + sum}
			out, err := runInstall(t, shell, base, args...)
			if err != nil || !strings.Contains(out, "SHA-256 matches --sha256-"+installArch(t)) {
				t.Errorf("%v: %v\n%s", shell, err, out)
			}
		}
	})

	t.Run("policy_needs_proof_from_outside_the_release", func(t *testing.T) {
		for _, args := range [][]string{{"--version", v}, {"--version", v, "--dry-run"}} {
			base := fakeRelease(t, v, false, "")
			mark := swapRelease(t, base, v)
			root := t.TempDir()
			out, err := runInstallEnv(t, sh, base, []string{"OPPACRYPT_POLKIT=1", "OPPACRYPT_ROOT=" + root}, args...)
			if err == nil || !strings.Contains(out, "needs proof from outside the release") {
				t.Errorf("%v: want refusal, got err=%v\n%s", args, err, out)
			}
			if _, err := os.Stat(mark); !os.IsNotExist(err) {
				t.Error("the binary ran")
			}
			nothing(t, root)
		}
	})

	t.Run("policy_accepts_the_attestation", func(t *testing.T) {
		for exit, wantOK := range map[string]bool{"0": true, "1": false} {
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "gh"), []byte("#!/bin/sh\nexit "+exit+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			out, err := runInstallEnv(t, sh, fakeRelease(t, v, false, ""), []string{"OPPACRYPT_POLKIT=1", "OPPACRYPT_ROOT=" + root,
				"OPPACRYPT_VERIFY_ATTESTATION=1", "PATH=" + bin + ":" + os.Getenv("PATH")}, "--version", v)
			if (err == nil) != wantOK {
				t.Errorf("gh exit %s: err=%v\n%s", exit, err, out)
			}
			if !wantOK {
				nothing(t, root)
			}
		}
	})

	t.Run("bad_arguments", func(t *testing.T) {
		mine, other := "--sha256-amd64", "--sha256-arm64"
		if installArch(t) == "arm64" {
			mine, other = other, mine
		}
		sum := strings.Repeat("a", 64)
		for want, args := range map[string][]string{
			"needs a value":                    {"--version", v, mine},
			"needs --version":                  {mine, sum},
			"no " + mine + " given":            {"--version", v, other, sum},
			mine + " needs a SHA-256":          {"--version", v, mine, sum[1:]},
			mine + " needs a SHA-256 (64 hex ": {"--version", v, mine + "="},
			"got '" + sum[1:] + "g'":           {"--version", v, mine, sum[1:] + "g"},
			"got '" + sum + "a'":               {"--version", v, mine + "=" + sum + "a"},
		} {
			dir := filepath.Join(t.TempDir(), "bin")
			out, err := runInstall(t, sh, "file:///nonexistent", append(args, "--dir", dir, "--dry-run")...)
			if want == "needs a value" {
				out, err = runInstall(t, sh, "file:///nonexistent", args...)
			}
			if err == nil || !strings.Contains(out, want) {
				t.Errorf("%v: want %q, got err=%v\n%s", args, want, err, out)
			}
		}
	})
}

// polkit only watches policy directories that existed when it started, so the
// first install has to make it read the new one.
func TestInstallScriptActivatesPolicy(t *testing.T) {
	script, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, systemctl, calls, want string }{
		{"known", "exit 9", "", ""},
		{"reload", `[ "$1" = reload ] && : >"$STATE"`, "reload polkit\n", "polkit knows the policy"},
		{"restart", `[ "$1" = try-restart ] && : >"$STATE"`, "reload polkit\ntry-restart polkit\n", "polkit knows the policy"},
		{"unknown", "exit 1", "reload polkit\ntry-restart polkit\n", "warning: polkit does not know the policy yet"},
	} {
		for _, shell := range shells(t) {
			t.Run(tc.name+"/"+filepath.Base(shell[len(shell)-1]), func(t *testing.T) {
				dir := t.TempDir()
				state, calls := filepath.Join(dir, "known"), filepath.Join(dir, "calls")
				files := map[string]string{
					"pkaction":  "#!/bin/sh\n[ -e \"$STATE\" ]\n",
					"systemctl": "#!/bin/sh\necho \"$@\" >>\"$CALLS\"\n" + tc.systemctl + "\n",
					// Only the function: main would install into the real /usr/local.
					"script": strings.TrimSuffix(string(script), "main \"$@\"\n") + "polkit_sudo=\nactivate_policy\n",
				}
				if tc.name == "known" {
					files["known"] = ""
				}
				for name, content := range files {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil { //nolint:gosec // G306: stubs have to be executable
						t.Fatal(err)
					}
				}
				cmd := exec.Command(shell[0], append(append([]string{}, shell[1:]...), filepath.Join(dir, "script"))...) //nolint:gosec // G204: test shells
				cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "STATE="+state, "CALLS="+calls, "NO_COLOR=1")
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				got, _ := os.ReadFile(calls)
				if string(got) != tc.calls || !strings.Contains(string(out), tc.want) {
					t.Errorf("calls %q, want %q; output:\n%s", got, tc.calls, out)
				}
			})
		}
	}
}

// TestInstallScriptMatchesRelease keeps install.sh, the Makefile and the
// release workflow agreeing on asset names, so a rename cannot ship an
// installer that 404s.
func TestInstallScriptMatchesRelease(t *testing.T) {
	script, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	mk, err := os.ReadFile("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	rel, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(script)
	for _, want := range []string{
		`asset="oppacrypt-cli-linux-${arch}"`,
		`${base}/v${version}/SHA256SUMS`,
		`REPO="hexawulf/oppacrypt-cli"`,
		`DEFAULT_DIR="/usr/local/bin"`,
		"\nmain \"$@\"\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("install.sh lacks %q", want)
		}
	}
	if !strings.HasSuffix(s, "main \"$@\"\n") {
		t.Error("install.sh must end with the main call, so a truncated download never runs")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if !strings.Contains(string(mk), "dist/oppacrypt-cli-linux-"+arch) {
			t.Errorf("Makefile dist does not build oppacrypt-cli-linux-%s", arch)
		}
		if !strings.Contains(string(rel), "oppacrypt-cli-linux-"+arch) {
			t.Errorf("release.yml does not ship oppacrypt-cli-linux-%s", arch)
		}
	}
	if !strings.Contains(string(rel), "release/SHA256SUMS") {
		t.Error("release.yml does not upload SHA256SUMS")
	}
}
