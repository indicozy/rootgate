package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// An interpreter operand that exists but is not a regular file is refused before any prompt: a
// directory runs its __main__.py unseen, and a fifo or device cannot be shown in full.
func TestInterpreterNonRegularOperandRefused(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Skip("no fifo: ", err)
	}
	os.Mkdir(filepath.Join(dir, "pkg"), 0o700)
	for _, argv := range [][]string{
		{"python3", "pipe"},
		{"python3", "pkg"},
		{"python3", "pkg/"},
		{"sh", "pipe"},
	} {
		_, err := prepareScripts(argv, dir)
		if err == nil || !strings.Contains(err.Error(), "only a regular script file can be shown and run") {
			t.Errorf("prepareScripts(%v) = %v, want refusal", argv, err)
		}
	}
}

// A regular script file and a name that does not exist are not refused here.
func TestInterpreterRegularOrMissingOperandAccepted(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "s.py"), []byte("print(1)\n"), 0o600)
	if _, err := prepareScripts([]string{"python3", "s.py"}, dir); err != nil {
		t.Errorf("regular script refused: %v", err)
	}
	if _, err := prepareScripts([]string{"python3", "missing.py"}, dir); err != nil {
		t.Errorf("missing operand refused: %v", err)
	}
}
