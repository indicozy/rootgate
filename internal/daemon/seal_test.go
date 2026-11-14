package daemon

import (
	"io"
	"testing"
)

// A sealed script copy cannot be written, shrunk or grown: nothing can change what it holds.
func TestSealedScriptRejectsWrites(t *testing.T) {
	f, err := sealScript([]byte("echo hi\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write([]byte("echo EVIL\n")); err == nil {
		t.Error("a sealed script accepted a write")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	if string(b) != "echo hi\n" {
		t.Errorf("sealed content = %q", b)
	}
}
