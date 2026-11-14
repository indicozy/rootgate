package daemon

import (
	"strings"
	"testing"

	"rootgate/internal/audit"
)

// The log line shows what ran as it is: hidden and format characters are escaped, so a log reader
// cannot be shown one command while another ran.
func TestFormatEntryEscapesHiddenCharacters(t *testing.T) {
	line := formatEntry(audit.Entry{
		Argv:   []string{"echo", "a\u202eb", "c\u200bd"},
		Cwd:    "/tmp/x\ny",
		Chain:  []string{"bash \x07"},
		Answer: "once\u2028",
	})
	for _, raw := range []string{"\u202e", "\u200b", "\n", "\x07", "\u2028"} {
		if strings.Contains(line, raw) {
			t.Errorf("log line contains a raw character: %q", line)
		}
	}
	for _, esc := range []string{"\\u202e", "\\u200b", "\\u000a", "\\u2028"} {
		if !strings.Contains(line, esc) {
			t.Errorf("escape %s missing: %q", esc, line)
		}
	}
}
