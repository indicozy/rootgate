package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A same-size rewrite with the mtime put back still changes the snapshot: ctime cannot be set by
// the writer, so it catches what mtime does not.
func TestSnapshotCatchesRewriteWithRestoredMtime(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	os.WriteFile(f, []byte("one"), 0o600)
	st, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	before := Snapshot([]string{"cat", f}, dir)
	mtime := st.ModTime()
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(f, []byte("two"), 0o600) // same size, new content
	if err := os.Chtimes(f, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	after := Snapshot([]string{"cat", f}, dir)
	if equal(before, after) {
		t.Error("a same-size rewrite with the mtime restored must change the snapshot")
	}
}
