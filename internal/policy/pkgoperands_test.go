package policy

import (
	"os"
	"path/filepath"
	"testing"
)

// Bundle and image files named as package operands are files, not package names.
func TestBundleSuffixesAreFiles(t *testing.T) {
	for _, a := range []string{"evil.flatpak", "evil.flatpakref", "evil.flatpakrepo", "x.snap",
		"x.appimage", "x.AppImage", "x.APPIMAGE", "x.rpm", "x.deb", "x.whl"} {
		if !packageFileSuffix(a) {
			t.Errorf("packageFileSuffix(%q) = false, want true", a)
		}
	}
	for _, a := range []string{"org.gnome.Calculator", "ripgrep", "flatpak-runtime"} {
		if packageFileSuffix(a) {
			t.Errorf("packageFileSuffix(%q) = true, want false", a)
		}
	}
}

// A promoted flatpak install pattern must not match a bundle or repo file, as tier 1.
func TestFlatpakBundleOperandNotTier1(t *testing.T) {
	pat, err := ParsePattern("flatpak install <pkg>...")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"evil.flatpakref", "evil.flatpak", "evil.flatpakrepo"} {
		argv := []string{"flatpak", "install", name}
		if matchWords(pat.Words, argv, env{home: "/home/test", cwd: dir}, true) {
			t.Errorf("flatpak install %s matched <pkg>... (tier 1)", name)
		}
		if _, err := GeneralizeIn(argv, "/home/test", dir); err == nil {
			t.Errorf("GeneralizeIn(flatpak install %s): want refusal", name)
		}
	}
	argv := []string{"flatpak", "install", "org.gnome.Calculator"}
	if !matchWords(pat.Words, argv, env{home: "/home/test", cwd: dir}, true) {
		t.Error("a plain flatpak id should still match <pkg>...")
	}
}

// "." and ".." are not package names, in a promoted pattern or in Allow always.
func TestDotOperandsNotTier1(t *testing.T) {
	pat, err := ParsePattern("dnf install <pkg>...")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{".", ".."} {
		argv := []string{"dnf", "install", name}
		if matchWords(pat.Words, argv, env{home: "/home/test", cwd: dir}, true) {
			t.Errorf("dnf install %s matched <pkg>... (tier 1)", name)
		}
		if _, err := GeneralizeIn(argv, "/home/test", dir); err == nil {
			t.Errorf("GeneralizeIn(dnf install %s): want refusal", name)
		}
	}
}

// A <pkg> operand that names an entry in the request's cwd is not tier 1: it could mean that file.
// The check is an lstat, so a directory and a dangling symlink count too.
func TestPackageNamedLikeCwdEntryNotTier1(t *testing.T) {
	pat, err := ParsePattern("flatpak install <pkg>...")
	if err != nil {
		t.Fatal(err)
	}
	argv := []string{"flatpak", "install", "ripgrep"}

	empty := t.TempDir()
	if !matchWords(pat.Words, argv, env{home: "/home/test", cwd: empty}, true) {
		t.Fatal("flatpak install ripgrep with no such entry should match <pkg>...")
	}

	withFile := t.TempDir()
	os.WriteFile(filepath.Join(withFile, "ripgrep"), []byte("x"), 0o600)
	if matchWords(pat.Words, argv, env{home: "/home/test", cwd: withFile}, true) {
		t.Error("a cwd file named ripgrep: flatpak install ripgrep matched <pkg>... (tier 1)")
	}

	withDir := t.TempDir()
	os.Mkdir(filepath.Join(withDir, "ripgrep"), 0o700)
	if matchWords(pat.Words, argv, env{home: "/home/test", cwd: withDir}, true) {
		t.Error("a cwd directory named ripgrep: matched <pkg>... (tier 1)")
	}

	withLink := t.TempDir()
	os.Symlink("/nonexistent/target", filepath.Join(withLink, "ripgrep"))
	if matchWords(pat.Words, argv, env{home: "/home/test", cwd: withLink}, true) {
		t.Error("a dangling cwd symlink named ripgrep: matched <pkg>... (tier 1)")
	}
}

// Allow always refuses the same names when they are in the cwd, and offers the plain case.
func TestGeneralizePackageOperandChecksCwd(t *testing.T) {
	withFile := t.TempDir()
	os.WriteFile(filepath.Join(withFile, "ripgrep"), []byte("x"), 0o600)
	if _, err := GeneralizeIn([]string{"flatpak", "install", "ripgrep"}, "/home/test", withFile); err == nil {
		t.Error("flatpak install ripgrep with a cwd file of that name: want refusal")
	}

	empty := t.TempDir()
	g, err := GeneralizeIn([]string{"flatpak", "install", "ripgrep"}, "/home/test", empty)
	if err != nil {
		t.Fatalf("flatpak install ripgrep with no such entry: %v", err)
	}
	if g.Raw != "flatpak install <pkg>..." {
		t.Errorf("raw = %q", g.Raw)
	}
	if _, err := GeneralizeIn([]string{"dnf", "install", "ripgrep"}, "/home/test", empty); err != nil {
		t.Errorf("dnf install ripgrep with no such entry: %v", err)
	}
}
