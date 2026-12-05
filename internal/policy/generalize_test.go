package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestGeneralize(t *testing.T) {
	tests := []struct {
		argv []string
		want string
	}{
		{[]string{"dnf", "install", "ripgrep", "fd-find"}, "dnf install <pkg>..."},
		{[]string{"dnf", "install", "-y", "ripgrep"}, "dnf install -y <pkg>..."},
		{[]string{"systemctl", "restart", "tg-bridge.service"}, "systemctl restart tg-bridge.service"},
		{[]string{"systemctl", "restart", "a.service", "b.service"}, "systemctl restart a.service b.service"},
		{[]string{"chmod", "600", "/etc/tg-bridge.env"}, "chmod 600 /etc/tg-bridge.env"},
		{[]string{"nice", "-n", "19", "dnf", "upgrade"}, "dnf upgrade"},
		{[]string{"/opt/dnf", "remove", "htop"}, "/opt/dnf remove <pkg>..."},
	}
	for _, tc := range tests {
		got, err := GeneralizeIn(tc.argv, "/home/owner", "/")
		if err != nil {
			t.Fatalf("Generalize(%q): %v", tc.argv, err)
		}
		if got.Raw != tc.want {
			t.Errorf("Generalize(%q).Raw = %q, want %q", tc.argv, got.Raw, tc.want)
		}
		// the generalized pattern must match the normalized argv it came from
		norm, _ := normalize(tc.argv)
		if !got.Match(norm, "/home/owner") {
			t.Errorf("generalized %q does not match its own argv %q", got.Raw, norm)
		}
	}
}

// Tier-3 argv must stay tier 3 even if its generalized pattern is promoted into always.
func TestGeneralizedNeverCoversTier3(t *testing.T) {
	examples := [][]string{
		{"rm", "-rf", "/tmp/x"},
		{"env", "FOO=1", "rm", "-rf", "/"},
		{"dd", "if=/dev/zero", "of=/dev/sdb"},
		{"bash", "-c", "ls"},
		{"systemctl", "restart", "rootgated"},
		{"powermode", "turbo"},
		{"tee", "/etc/sudoers.d/x"},
		{"cp", "x", "/etc/rootgate/policy.toml"},
		{"/usr/bin/rm", "-r", "/x"},
	}
	for _, argv := range examples {
		pol := seed(t)
		tier, _ := pol.Classify(argv, "/home/owner")
		if tier != TierAlwaysAsk {
			t.Fatalf("example %q is tier %v, want 3", argv, tier)
		}
		g, err := GeneralizeIn(argv, "/home/owner", "/")
		if err != nil {
			continue // refused: nothing is promoted, so nothing can widen
		}
		pol.Always = append(pol.Always, g)
		if got, _ := pol.Classify(argv, "/home/owner"); got != TierAlwaysAsk {
			t.Errorf("after promoting %q, argv is tier %v, want 3", g.Raw, got)
		}
	}
}

// Words that would re-parse as something else (wildcards, placeholders, quotes, spaces) must
// never be written into a pattern: "Allow always" on them is refused.
func TestGeneralizeRefusesInjection(t *testing.T) {
	bad := [][]string{
		{"echo", "x <any>..."},
		{"echo", "x <any>...", "y"},
		{"echo", "a*"},
		{"echo", "a<b"},
		{"echo", "a>b"},
		{"echo", "a\"b"},
		{"echo", "a'b"},
		{"echo", "#comment"},
		{"echo", "=x"},
		{"echo", "a\nb"},
		{"echo", "a\x01b"},
		{"ls", "my file"},
		{"chmod", "600", "/home/x/my file"},
		{"ls", "file..."},
	}
	for _, argv := range bad {
		if _, err := GeneralizeIn(argv, "/home/owner", "/"); err == nil {
			t.Errorf("Generalize(%q): want refusal, got a pattern", argv)
		}
	}
}

// Every generalized pattern must re-parse into exactly the words it was built from.
func TestGeneralizedRoundTrip(t *testing.T) {
	argvs := [][]string{
		{"dnf", "install", "ripgrep", "fd-find"},
		{"dnf", "install", "-y", "ripgrep"},
		{"systemctl", "restart", "tg-bridge.service"},
		{"chmod", "600", "/etc/tg-bridge.env"},
		{"nice", "-n", "19", "dnf", "upgrade"},
		{"/opt/dnf", "remove", "htop"},
	}
	for _, argv := range argvs {
		g, err := GeneralizeIn(argv, "/home/owner", "/")
		if err != nil {
			t.Fatalf("Generalize(%q): %v", argv, err)
		}
		back, err := ParsePattern(g.Raw)
		if err != nil {
			t.Errorf("Raw %q does not parse: %v", g.Raw, err)
			continue
		}
		if !reflect.DeepEqual(back.Words, g.Words) {
			t.Errorf("Raw %q re-parses to different words", g.Raw)
		}
	}
}

// Writable or non-root paths cannot be promoted: any argv element that exists and is not owned by
// root, or sits under a directory a non-root user can write (checked up to /), is refused.
func TestWritablePathsRefused(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ownership checks need a non-root test user")
	}
	f := filepath.Join(t.TempDir(), "conf")
	os.WriteFile(f, []byte("x"), 0o600)
	if _, err := GeneralizeIn([]string{"chmod", "600", f}, "/home/test", "/"); err == nil {
		t.Error("chmod on a file under /tmp (writable by other users) must be refused")
	}
	// does not exist yet: checked from the nearest existing ancestor, which is writable
	if _, err := GeneralizeIn([]string{"chmod", "600", filepath.Join(t.TempDir(), "new")}, "/home/test", "/"); err == nil {
		t.Error("a nonexistent path whose nearest existing ancestor is writable must be refused")
	}
	if _, err := GeneralizeIn([]string{"chmod", "600", "/etc/example.conf"}, "/home/test", "/"); err != nil {
		t.Errorf("a path under root-owned /etc: %v", err)
	}
}
