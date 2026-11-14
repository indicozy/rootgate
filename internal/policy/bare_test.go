package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A bare name is trusted only if the binary it resolves to is root-owned and not writable by a
// non-root user. A user-owned binary on the secure PATH (for example /usr/bin/tool) is tier 3 and never
// promotable.
func TestBareUserOwnedBinaryTier3(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("needs a non-root test user")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "fakebin")
	os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755)
	saved := SecureDirs
	SecureDirs = []string{dir}
	t.Cleanup(func() { SecureDirs = saved })

	if ResolveBare("fakebin") != bin {
		t.Fatalf("ResolveBare = %q, want %q", ResolveBare("fakebin"), bin)
	}
	p := seed(t)
	if got, _ := p.ClassifyIn([]string{"fakebin", "x"}, "/home/test", "/"); got != TierAlwaysAsk {
		t.Errorf("user-owned bare binary = %v, want 3", got)
	}
	if _, err := GeneralizeIn([]string{"fakebin", "x"}, "/home/test", "/"); err == nil {
		t.Error("user-owned bare binary must not be promotable")
	}
	snap := Snapshot([]string{"fakebin", "x"}, "/")
	found := false
	for _, s := range snap {
		if strings.HasPrefix(s, "binary "+bin) {
			found = true
		}
	}
	if !found {
		t.Errorf("snapshot lacks the resolved binary: %q", snap)
	}
}

// A bare name that resolves to nothing is not tier 1 (it cannot run).
func TestBareUnresolvedNotTier1(t *testing.T) {
	saved := SecureDirs
	SecureDirs = []string{t.TempDir()}
	t.Cleanup(func() { SecureDirs = saved })
	p := seed(t)
	if got, _ := p.ClassifyIn([]string{"nosuchcommand"}, "/home/test", "/"); got == TierAlways {
		t.Error("an unresolved bare name is not tier 1")
	}
}
