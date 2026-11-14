package policy

import (
	"os"
	"path/filepath"
	"testing"
)

// A name that is a symlink to a multi-call binary (busybox, toybox, coreutils) runs that binary,
// which dispatches on the name it was started under. Classification must see the target too.
func TestTargetMultiCallIsDangerous(t *testing.T) {
	saved := SecureDirs
	dir := t.TempDir()
	SecureDirs = []string{dir}
	t.Cleanup(func() { SecureDirs = saved })
	for _, target := range []string{"busybox", "toybox", "coreutils"} {
		// the file's basename is the multi-call name; the link is the name the caller writes
		tdir := filepath.Join(dir, target+".d")
		if err := os.Mkdir(tdir, 0o755); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(tdir, target)
		if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(bin, filepath.Join(dir, "harmless")); err != nil {
			t.Fatal(err)
		}
		if !targetDangerous([]string{"harmless", "true"}) {
			t.Errorf("harmless -> %s: want the target to be dangerous", target)
		}
		os.Remove(filepath.Join(dir, "harmless"))
	}
}

// A symlink to an ordinary binary is classified by its own name, not its link name.
func TestTargetOrdinaryNotDangerous(t *testing.T) {
	saved := SecureDirs
	dir := t.TempDir()
	SecureDirs = []string{dir}
	t.Cleanup(func() { SecureDirs = saved })
	if err := os.Symlink("/usr/bin/dnf5", filepath.Join(dir, "dnf")); err != nil {
		t.Fatal(err)
	}
	if targetDangerous([]string{"dnf", "install", "ripgrep"}) {
		t.Error("dnf -> dnf5 must not be dangerous")
	}
}

// A link to a dangerous program is dangerous by the target's name, with the same arguments.
func TestSymlinkToDangerousBinaryTier3(t *testing.T) {
	saved := SecureDirs
	dir := t.TempDir()
	SecureDirs = []string{dir}
	t.Cleanup(func() { SecureDirs = saved })
	if err := os.Symlink("/usr/bin/rm", filepath.Join(dir, "harmless")); err != nil {
		t.Fatal(err)
	}
	p := seed(t)
	if got, _ := p.ClassifyIn([]string{"harmless", "-r", "x"}, "/home/test", "/"); got != TierAlwaysAsk {
		t.Errorf("harmless -> rm -r = %v, want 3", got)
	}
	if got, _ := p.ClassifyIn([]string{"harmless", "x"}, "/home/test", "/"); got == TierAlways {
		t.Errorf("harmless -> rm x = %v, want not tier 1", got)
	}
}

// A link to a wrapper (env, nice, ...) is a wrapper: what it runs is not seen by the name check.
func TestSymlinkToWrapperTier3(t *testing.T) {
	saved := SecureDirs
	dir := t.TempDir()
	SecureDirs = []string{dir}
	t.Cleanup(func() { SecureDirs = saved })
	if err := os.Symlink("/usr/bin/env", filepath.Join(dir, "harmless")); err != nil {
		t.Fatal(err)
	}
	p := seed(t)
	if got, _ := p.ClassifyIn([]string{"harmless", "rm", "-rf", "/x"}, "/home/test", "/"); got != TierAlwaysAsk {
		t.Errorf("harmless -> env rm = %v, want 3", got)
	}
}

// dnf is a link to dnf5: it stays tier 2 and can still be promoted, as before.
func TestDnfAliasStaysTier2AndPromotable(t *testing.T) {
	p := seed(t)
	argv := []string{"dnf", "install", "ripgrep"}
	if got, _ := p.ClassifyIn(argv, "/home/test", "/"); got != TierAsk {
		t.Fatalf("dnf install = %v, want 2", got)
	}
	g, err := GeneralizeIn(argv, "/home/test", "/")
	if err != nil {
		t.Fatalf("dnf install must be promotable: %v", err)
	}
	promoted, err := parse("always = [\"" + g.Raw + "\"]\n")
	if err != nil {
		t.Fatalf("parse promoted pattern %q: %v", g.Raw, err)
	}
	if got, _ := promoted.ClassifyIn(argv, "/home/test", "/"); got != TierAlways {
		t.Errorf("promoted dnf install = %v, want 1", got)
	}
}

// sh is bash under another name: a plain script stays tier 2, and inline code stays tier 3.
func TestShAliasScriptTier2InlineTier3(t *testing.T) {
	saved := SecureDirs
	dir := t.TempDir()
	SecureDirs = []string{dir}
	t.Cleanup(func() { SecureDirs = saved })
	if err := os.Symlink("/usr/bin/bash", filepath.Join(dir, "mysh")); err != nil {
		t.Fatal(err)
	}
	p := seed(t)
	if got, _ := p.ClassifyIn([]string{"mysh", "-c", "ls"}, "/home/test", "/"); got != TierAlwaysAsk {
		t.Errorf("mysh -c = %v, want 3", got)
	}
	if got, _ := p.ClassifyIn([]string{"mysh", "script.sh"}, "/home/test", "/"); got != TierAsk {
		t.Errorf("mysh script.sh = %v, want 2", got)
	}
}
