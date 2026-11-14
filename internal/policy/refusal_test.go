package policy

import (
	"strings"
	"testing"
)

// AlwaysRefusal says, in plain words, why a request cannot be allowed always; "" means it can.
func TestAlwaysRefusalPlainWords(t *testing.T) {
	if r := AlwaysRefusal([]string{"dnf", "install", "ripgrep"}, "/home/test", "/"); r != "" {
		t.Errorf("a plain install should be allowable, got %q", r)
	}
	r := AlwaysRefusal([]string{"echo", "hi"}, "/home/test", "/")
	if r == "" || !strings.Contains(r, "hi") {
		t.Errorf("bare operand: reason %q should name it", r)
	}
	if strings.Contains(r, "cannot allow") {
		t.Errorf("the reason should read as plain words: %q", r)
	}
	if r := AlwaysRefusal([]string{"echo", "hi"}, "/home/test", ""); !strings.Contains(r, "working directory") {
		t.Errorf("no working directory: reason %q", r)
	}
}
