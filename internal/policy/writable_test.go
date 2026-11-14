package policy

import (
	"os"
	"path/filepath"
	"testing"
)

// Allow always never names a path a non-root user could have changed: not a symlink into such a
// path, not a root-owned file in a user-writable directory, not a group-writable directory.
func TestWritablePathChecks(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ownership checks need a non-root test user")
	}
	dir := t.TempDir() // under /tmp: writable by others, so every case below should refuse
	userFile := filepath.Join(dir, "mine")
	os.WriteFile(userFile, []byte("x"), 0o600)
	link := filepath.Join(dir, "link")
	os.Symlink(userFile, link)

	refuse := []string{userFile, link, dir}
	for _, p := range refuse {
		if _, err := GeneralizeIn([]string{"chmod", "600", p}, "/home/test", "/"); err == nil {
			t.Errorf("chmod 600 %s: want refusal (path is writable by a non-root user)", p)
		}
	}
}

// A root-owned file in root-owned directories is still allowed.
func TestRootOwnedBinaryAllowed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("needs a non-root test user")
	}
	if _, err := os.Stat("/usr/bin/true"); err != nil {
		t.Skip("no /usr/bin/true")
	}
	if _, err := GeneralizeIn([]string{"/usr/bin/true"}, "/home/test", "/"); err != nil {
		t.Errorf("root-owned binary in root-owned directories must be allowed: %v", err)
	}
}
