package policy

import (
	"os"
	"path/filepath"
	"testing"
)

// Commands that read the working directory, and relative paths, cannot be promoted: the same
// words would mean something else in another directory.
func TestCwdSensitiveRefused(t *testing.T) {
	cases := [][]string{
		{"make"},
		{"make", "-C", "build"},
		{"cmake", "."},
		{"ninja"},
		{"meson", "setup", "b"},
		{"cargo", "build"},
		{"go", "test", "./..."},
		{"npm", "install"},
		{"npx", "tsc"},
		{"pnpm", "i"},
		{"yarn"},
		{"pip3", "install", "x"},
		{"python3", "-m", "pytest"},
		{"dnf", "install", "x.rpm"},
		{"rpm", "-i", "x.rpm"},
		{"cp", "./x", "/usr/x"},
		{"chmod", "600", "build/x"},
		{"cat", ".."},
	}
	for _, argv := range cases {
		if _, err := GeneralizeIn(argv, "/home/test", "/"); err == nil {
			t.Errorf("GeneralizeIn(%q): want refusal", argv)
		}
	}
}

// A dnf argument that names an existing file in the working directory is not a package name.
func TestDnfExistingFileRefused(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ripgrep"), []byte("x"), 0o644)
	if _, err := GeneralizeIn([]string{"dnf", "install", "ripgrep"}, "/home/test", dir); err == nil {
		t.Error("dnf install of an existing file name in cwd must be refused")
	}
	if _, err := GeneralizeIn([]string{"dnf", "install", "fd-find"}, "/home/test", dir); err != nil {
		t.Errorf("dnf install of a plain package name: %v", err)
	}
}

// <pkg> rejects anything with a slash or a package-file suffix.
func TestPkgRejectsPathsAndPackageFiles(t *testing.T) {
	p, err := ParsePattern("dnf install <pkg>...")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"./x.rpm", "x.rpm", "x.deb", "x.whl", "/abs/x", "a/b"} {
		if p.Match([]string{"dnf", "install", a}, "/home/test") {
			t.Errorf("<pkg> matched %q", a)
		}
	}
	if !p.Match([]string{"dnf", "install", "ripgrep", "fd-find"}, "/home/test") {
		t.Error("<pkg> should still match plain names")
	}
}
