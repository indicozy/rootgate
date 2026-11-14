package policy

import (
	"os"
	"path/filepath"
	"testing"
)

// A path argument that is a symlink, a dangling symlink, or reached through a non-root symlink is
// tier 3, and never gets an always pattern.
func TestSymlinkArgumentsTier3(t *testing.T) {
	p := seed(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "file")
	os.WriteFile(target, []byte("x"), 0o600)
	link := filepath.Join(dir, "link")
	os.Symlink(target, link)
	dangling := filepath.Join(dir, "dangling")
	os.Symlink(filepath.Join(dir, "nowhere"), dangling)
	userDir := filepath.Join(dir, "udir")
	os.Mkdir(userDir, 0o755)
	os.Symlink(dir, filepath.Join(dir, "dlink")) // a user-owned directory symlink
	for _, argv := range [][]string{
		{"cat", link},
		{"cat", dangling},
		{"cat", filepath.Join(dir, "dlink", "file")},
	} {
		if got, _ := p.ClassifyIn(argv, "/home/test", dir); got != TierAlwaysAsk {
			t.Errorf("ClassifyIn(%q) = %v, want 3", argv, got)
		}
		if _, err := GeneralizeIn(argv, "/home/test", dir); err == nil {
			t.Errorf("GeneralizeIn(%q): want refusal (symlink)", argv)
		}
	}
	if got, _ := p.ClassifyIn([]string{"/bin/true"}, "/home/test", "/"); got == TierAlwaysAsk {
		t.Errorf("/bin/true (a root-owned symlink in the path) = %v, want not refused", got)
	}
}

// Snapshot changes when the target of an argument is replaced: the daemon refuses to run then.
func TestSnapshotDetectsReplacement(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	os.WriteFile(f, []byte("one"), 0o600)
	before := Snapshot([]string{"cat", f}, dir)
	os.Remove(f)
	os.WriteFile(f, []byte("two"), 0o600)
	after := Snapshot([]string{"cat", f}, dir)
	if equal(before, after) {
		t.Error("a replaced target must change the snapshot")
	}
	if !equal(after, Snapshot([]string{"cat", f}, dir)) {
		t.Error("an unchanged target must give the same snapshot")
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
