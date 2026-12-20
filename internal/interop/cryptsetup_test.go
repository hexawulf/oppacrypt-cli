//go:build interop

package interop

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/hexawulf/oppacrypt-cli/internal/volume"
)

// TestCryptsetupOnly is the CI-runnable subset of the interop matrix: it needs
// root, loop devices and dm-crypt (present on GitHub's ubuntu runners, which
// have sudo but no veracrypt). It also runs under `make interop` locally. If
// the host lacks loop devices it skips; no existing test is skipped.
func TestCryptsetupOnly(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("losetup"); err != nil {
		t.Skip("no losetup on this host")
	}
	if out, err := exec.Command("losetup", "-f").CombinedOutput(); err != nil {
		t.Skipf("no free loop device: %v: %s", err, out)
	}
	if _, err := exec.LookPath("cryptsetup"); err != nil {
		t.Skip("no cryptsetup on this host")
	}

	for _, pim := range []int{0, 7} {
		t.Run(fmt.Sprintf("pim=%d", pim), func(t *testing.T) {
			const size = 8 << 20
			vault := filepath.Join(t.TempDir(), "cs-only.vc")
			if err := volume.Create(vault, size, []byte(pass), pim); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = exec.Command("cryptsetup", "close", csName).Run() })

			dev := csOpen(t, vault, pim)
			if got := devSize(t, dev); got != fmt.Sprint(size-volume.Overhead) {
				t.Errorf("cryptsetup device size %s, want %d", got, size-volume.Overhead)
			}
			a := bytes.Repeat([]byte("cryptsetup-only-ci.............."), 16)
			writeAt(t, dev, 0, a)
			csClose(t)

			// oppacrypt-cli verifies both headers, and cryptsetup reads the same
			// bytes back through its own mapping.
			r, err := volume.Verify(vault, []byte(pass), pim)
			if err != nil || r.Primary.Err != nil || r.Backup.Err != nil {
				t.Fatalf("verify: %v / %+v", err, r)
			}
			r.Wipe()
			dev = csOpen(t, vault, pim)
			if got := readAt(t, dev, 0, 512); !bytes.Equal(got, a) {
				t.Errorf("cryptsetup read of sector 0: %q...", got[:32])
			}
			csClose(t)
		})
	}
}
