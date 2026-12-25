package oppacrypt

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestReleaseContract pins the release workflow contract with stdlib-only
// string/regex checks (no YAML library): the normal `go test ./...` run must
// keep .github/workflows/release.yml and ci.yml honest. It failed on main
// before release.yml existed (evidence: ci-contract-fail-1.log in the run).
func TestReleaseContract(t *testing.T) {
	rel, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatalf("release.yml missing: %v", err)
	}
	ci, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatalf("ci.yml missing: %v", err)
	}
	r := string(rel)
	c := string(ci)

	must := func(what, in string, re string) {
		t.Helper()
		if !regexp.MustCompile(re).MatchString(in) {
			t.Errorf("%s: /%s/ not found", what, re)
		}
	}

	// Trigger: only v* tags, never branches/PRs.
	must("release trigger", r, `tags:\s*\["v\*"\]`)
	// Two jobs: gate first, publish needs gate; only publish gets write.
	must("gate job", r, `(?m)^  gate:`)
	must("publish job", r, `(?m)^  publish:`)
	must("publish needs gate", r, `needs:\s*gate`)
	must("top-level permissions read-only", r, `(?m)^permissions:\n  contents: read$`)
	pubIdx := strings.Index(r, "  publish:")
	if pubIdx < 0 {
		t.Fatal("no publish job in release.yml")
	}
	pub := r[pubIdx:]
	for _, p := range []string{"contents: write", "id-token: write", "attestations: write"} {
		if !strings.Contains(pub, p) {
			t.Errorf("publish job lacks %q", p)
		}
	}
	gate := r[:pubIdx]
	if strings.Contains(gate, "id-token: write") || strings.Contains(gate, "attestations: write") {
		t.Error("gate job must not get id-token/attestations write")
	}
	// Every action SHA-pinned (40 hex), never a branch/tag ref, no credentials persisted.
	uses := regexp.MustCompile(`(?m)^\s*- uses: (\S+)@(\S+)`).FindAllStringSubmatch(r, -1)
	if len(uses) == 0 {
		t.Fatal("release.yml has no actions")
	}
	for _, u := range uses {
		if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(u[2]) {
			t.Errorf("action %s not SHA-pinned (ref %q)", u[1], u[2])
		}
	}
	if strings.Contains(r, "persist-credentials: true") {
		t.Error("persist-credentials: true found")
	}
	if strings.Count(r, "persist-credentials: false") < strings.Count(r, "actions/checkout@") {
		t.Error("every checkout must set persist-credentials: false")
	}
	// Concurrency and timeouts everywhere.
	must("concurrency", r, `concurrency:`)
	must("timeouts", r, `timeout-minutes:`)

	// Gate contents: lint, vet, race tests, pinned govulncheck = 0, tag==version,
	// dist build, reproducibility, E2E against the built binary.
	must("gofmt in gate", gate, `gofmt -l \.`)
	must("golangci-lint in gate", gate, `golangci-lint-action@`)
	must("vet plain", gate, `go vet \./\.\.\.`)
	must("vet interop", gate, `go vet -tags interop \./\.\.\.`)
	must("race tests", gate, `go test -race -count=1 \./\.\.\.`)
	must("govulncheck pinned in release", gate, `govulncheck@v[0-9.]+ \./\.\.\.`)
	must("tag vs source version", gate, `GITHUB_REF_NAME`)
	must("tag vs Makefile VERSION", gate, `make -s print-version`)
	must("dist build in gate", gate, `make dist`)
	must("built binary reports the tag", gate, `oppacrypt-cli-linux-amd64 version`)
	must("reproducible build", gate, `(?s)sha256sum dist/oppacrypt-cli-linux-\*.*diff`)
	must("E2E with OPPACRYPT_BIN", gate, `OPPACRYPT_BIN=.*oppacrypt-cli-linux-amd64`)

	// Publish contents: rebuild, SBOM per binary, SHA256SUMS, attestation, release.
	must("rebuild in publish", pub, `make dist`)
	must("syft pinned", pub, `anchore/syft/cmd/syft@v[0-9.]+`)
	must("cyclonedx output", pub, `cyclonedx-json=`)
	must("SHA256SUMS", pub, `sha256sum .* > SHA256SUMS`)
	must("attest-build-provenance SHA-pinned", pub, `actions/attest-build-provenance@[0-9a-f]{40}`)
	must("release notes from CHANGELOG", pub, `CHANGELOG\.md`)
	must("gh release create", pub, `(?s)gh release create .*--verify-tag`)
	// Release titles keep the tag's "v" ("oppacrypt-cli v0.2.0"), like every earlier release.
	must("title style", pub, `--title "oppacrypt-cli \$\{GITHUB_REF_NAME\}"`)
	must("attest-build-provenance v4", pub, `actions/attest-build-provenance@[0-9a-f]{40} # v4\.`)

	// The curl | sh installer: shellchecked on every PR, dry-run against the
	// live latest release, and every published release is installed through
	// it (checksum + attestation) by a read-only job that runs after publish.
	must("shellcheck install.sh in ci.yml", c, `shellcheck -s sh install\.sh`)
	must("installer live dry run in ci.yml", c, `sh install\.sh --dry-run`)
	viIdx := strings.Index(r, "  verify-install:")
	if viIdx < 0 {
		t.Fatal("no verify-install job in release.yml")
	}
	vi := r[viIdx:]
	must("verify-install needs publish", vi, `needs:\s*publish`)
	must("verify-install checks the attestation", vi, `OPPACRYPT_VERIFY_ATTESTATION: "1"`)
	must("verify-install runs install.sh for the tag", vi, `sh install\.sh --version "\$\{GITHUB_REF_NAME\}"`)
	if strings.Contains(vi, ": write") {
		t.Error("verify-install job must stay read-only")
	}

	// The CI interop job must fail, not pass, when the root test skips itself.
	must("interop-ci rejects skips", c, `--- SKIP`)

	// ci.yml also runs the pinned vulnerability scan, same version as the release.
	must("govulncheck job in ci.yml", c, `(?m)^  vuln:`)
	must("govulncheck pinned in ci.yml", c, `govulncheck@v[0-9.]+ \./\.\.\.`)
	v := regexp.MustCompile(`govulncheck@v([0-9.]+)`).FindStringSubmatch(r)
	cv := regexp.MustCompile(`govulncheck@v([0-9.]+)`).FindStringSubmatch(c)
	if v == nil || cv == nil || v[1] != cv[1] {
		t.Errorf("govulncheck versions differ between release (%v) and ci (%v)", v, cv)
	}

	// The publish job's SBOM tool also runs in CI, with the same version, so a
	// broken publish step fails a PR instead of burning a tag (v0.3.0 did).
	sv := regexp.MustCompile(`anchore/syft/cmd/syft@v([0-9.]+)`).FindStringSubmatch(r)
	csv := regexp.MustCompile(`anchore/syft/cmd/syft@v([0-9.]+)`).FindStringSubmatch(c)
	if sv == nil || csv == nil || sv[1] != csv[1] {
		t.Errorf("syft versions differ between release (%v) and ci (%v)", sv, csv)
	}

	// Releases are built with the go.mod Go version (setup-go go-version-file).
	// It must carry the standard-library security fixes up to Go 1.26.8, which
	// is also the minimum the pinned syft needs.
	gomod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^go 1\.(\d+)\.(\d+)$`).FindStringSubmatch(string(gomod))
	if m == nil {
		t.Fatal("go.mod has no full go 1.x.y line")
	}
	minor, _ := strconv.Atoi(m[1])
	patch, _ := strconv.Atoi(m[2])
	if minor < 26 || (minor == 26 && patch < 8) {
		t.Errorf("go.mod go 1.%d.%d: releases would build with an unpatched toolchain; need >= 1.26.8", minor, patch)
	}
}
