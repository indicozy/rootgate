package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func entry(id int) Entry {
	zero := 0
	return Entry{
		Time: time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC), ID: id, UID: 1000,
		Chain: []string{"claude"}, Argv: []string{"dnf", "info", "x"}, Cwd: "/tmp",
		Tier: 2, Channel: "desk", Answer: "once", Exit: &zero, DurationMS: 12,
	}
}

func TestWriteAndTail(t *testing.T) {
	l := &Logger{Path: filepath.Join(t.TempDir(), "requests.jsonl")}
	for i := 1; i <= 3; i++ {
		if err := l.Write(entry(i)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := l.Tail(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != 2 || got[1].ID != 3 {
		t.Fatalf("Tail(2) = %+v", got)
	}
	if got[1].Exit == nil || *got[1].Exit != 0 || got[1].Answer != "once" {
		t.Errorf("fields did not round-trip: %+v", got[1])
	}
}

func TestRotationKeepsThree(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "requests.jsonl")
	l := &Logger{Path: path, MaxBytes: 400}
	for i := 1; i <= 12; i++ {
		if err := l.Write(entry(i)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"requests.jsonl", "requests.jsonl.1", "requests.jsonl.2", "requests.jsonl.3"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s missing: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "requests.jsonl.4")); err == nil {
		t.Error("only three rotated files may be kept")
	}
	for _, name := range []string{"requests.jsonl", "requests.jsonl.1"} {
		b, _ := os.ReadFile(filepath.Join(dir, name))
		var e Entry
		if err := json.Unmarshal([]byte(firstLine(b)), &e); err != nil {
			t.Errorf("%s first line is not JSON: %v", name, err)
		}
	}
}

func firstLine(b []byte) string {
	for i, c := range b {
		if c == '\n' {
			return string(b[:i])
		}
	}
	return string(b)
}

// A line longer than 1 MiB is skipped with a marker; the entries around it still read.
func TestTailToleratesLongLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.jsonl")
	l := &Logger{Path: path}
	if err := l.Write(entry(1)); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o640)
	f.WriteString(strings.Repeat("x", 2<<20) + "\n")
	f.Close()
	if err := l.Write(entry(2)); err != nil {
		t.Fatal(err)
	}
	got, err := l.Tail(10)
	if err != nil {
		t.Fatalf("Tail: %v", err)
	}
	if len(got) != 3 || got[0].ID != 1 || got[2].ID != 2 || !strings.Contains(got[1].Note, "longer than 1 MiB") {
		t.Errorf("Tail = %+v", got)
	}
}
