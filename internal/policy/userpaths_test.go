package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("ownership checks need a non-root test user")
	}
}

func hasPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

// cp -r tree out in a user-writable cwd: both names are paths a user can change, the existing one
// and the destination that does not exist yet.
func TestUserPathsFlagsExistingAndMissingDestinationInUserDir(t *testing.T) {
	skipIfRoot(t)
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "tree"), 0o700)
	got := UserPaths([]string{"cp", "-r", "tree", "out"}, dir)
	for _, want := range []string{filepath.Join(dir, "tree"), filepath.Join(dir, "out")} {
		if !hasPath(got, want) {
			t.Errorf("UserPaths = %v, want it to include %s", got, want)
		}
	}
}

// A destination under a user directory, not yet created, is flagged through its nearest existing
// ancestor, whether it is written absolute or relative to the cwd.
func TestUserPathsFlagsMissingAbsoluteDestination(t *testing.T) {
	skipIfRoot(t)
	dir := t.TempDir()
	dest := filepath.Join(dir, "new", "deeper", "out")
	got := UserPaths([]string{"cp", "/usr/share/rootgate-missing-src", dest}, "/")
	if !hasPath(got, dest) {
		t.Errorf("UserPaths = %v, want the missing destination %s", got, dest)
	}
}

// Paths in root-owned directories are not flagged, existing or not.
func TestUserPathsSkipsRootOwnedPaths(t *testing.T) {
	skipIfRoot(t)
	if _, err := os.Stat("/usr/share"); err != nil {
		t.Skip("no /usr/share")
	}
	if st, err := os.Stat("/usr/share"); err != nil || uidOf(st) != 0 || writableByNonRoot(st) {
		t.Skip("/usr/share is not root-owned here")
	}
	got := UserPaths([]string{"cp", "/usr/share/rootgate-missing/a", "/usr/bin/true"}, "/home/test")
	if len(got) != 0 {
		t.Errorf("root-owned paths flagged: %v", got)
	}
}

// Options, the chmod mode and the package names of a table command are not paths.
func TestUserPathsIgnoresOptionsModesAndPackages(t *testing.T) {
	skipIfRoot(t)
	dir := t.TempDir()
	if got := UserPaths([]string{"dnf", "install", "-y", "ripgrep"}, dir); len(got) != 0 {
		t.Errorf("dnf package names flagged: %v", got)
	}
	if got := UserPaths([]string{"ls", "-l"}, "/home/test"); hasPath(got, "/home/test/-l") {
		t.Errorf("an option was flagged as a path: %v", got)
	}
	if got := UserPaths([]string{"chmod", "644", "/usr/share/rootgate-missing/a"}, "/home/test"); hasPath(got, "/home/test/644") {
		t.Errorf("the chmod mode was flagged as a path: %v", got)
	}
}

// A request with a user-writable path is refused for Allow always, whatever its tier, so the flag
// and the refusal never disagree.
func TestUserPathsAreNeverPromotable(t *testing.T) {
	skipIfRoot(t)
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "tree"), 0o700)
	argv := []string{"cp", "-r", "tree", "out"}
	if _, err := GeneralizeIn(argv, "/home/test", dir); err == nil {
		t.Error("cp with user-writable operands: want no Allow always")
	}
	if got := UserPaths(argv, dir); len(got) == 0 {
		t.Error("UserPaths empty for a user-writable cp")
	}
}

// The flag for an empty cwd: a relative name cannot be located, so it is not listed.
func TestUserPathsNoCwdNoRelativeFlags(t *testing.T) {
	if got := UserPaths([]string{"cp", "tree", "out"}, ""); len(got) != 0 {
		t.Errorf("relative names with no cwd flagged: %v", got)
	}
}

// The owner rule: a file a non-root uid owns is controlled at any mode, even under a chain the
// writability check calls clean. The chain check is injected so the owner rule is tested alone.
func TestUserControlledOwnerRuleIndependentOfChain(t *testing.T) {
	skipIfRoot(t)
	clean := func(string) bool { return false }
	f := filepath.Join(t.TempDir(), "mine")
	os.WriteFile(f, []byte("x"), 0o644)
	if !userControlled(f, clean) {
		t.Error("a 0644 file owned by the test uid is not controlled")
	}
	if userControlled("/usr/bin/true", clean) {
		t.Error("a root-owned binary is controlled under a clean chain")
	}
	if !userControlled("/usr/bin/true", func(string) bool { return true }) {
		t.Error("the chain check is ignored")
	}
}
