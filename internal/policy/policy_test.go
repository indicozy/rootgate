package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const seedPath = "../../policy.seed.toml"

func seed(t *testing.T) *Policy {
	t.Helper()
	p, err := Load(seedPath)
	if err != nil {
		t.Fatalf("load seed: %v", err)
	}
	return p
}

func TestParsePatternErrors(t *testing.T) {
	bad := []string{
		"",
		"chmod <x>",
		"...",
		"dnf install ...",
		"foo... bar",
		"chmod <path:relative/x>",
		"mk*fs <any>",
	}
	for _, s := range bad {
		if _, err := ParsePattern(s); err == nil {
			t.Errorf("ParsePattern(%q): want error, got nil", s)
		}
	}
	good := []string{"dnf install <pkg>...", "cp <any>... <path:/etc/rootgate/**>", "mkfs* <any>..."}
	for _, s := range good {
		if _, err := ParsePattern(s); err != nil {
			t.Errorf("ParsePattern(%q): %v", s, err)
		}
	}
}

func TestClassify(t *testing.T) {
	p := seed(t)
	tests := []struct {
		argv []string
		want Tier
	}{
		{[]string{"dnf", "install", "ripgrep"}, TierAsk},
		{[]string{"powermode", "default"}, TierAlways},
		{[]string{"powermode", "silent"}, TierAlways},
		{[]string{"powermode", "turbo"}, TierAlwaysAsk},
		{[]string{"rm", "-rf", "/tmp/x"}, TierAlwaysAsk},
		{[]string{"env", "FOO=1", "rm", "-rf", "/"}, TierAlwaysAsk},
		{[]string{"/usr/bin/rm", "-rf", "/"}, TierAlwaysAsk},
		{[]string{"nice", "-n", "19", "dd", "if=/dev/zero"}, TierAlwaysAsk},
		{[]string{"mkfs.ext4", "/dev/sdb1"}, TierAlwaysAsk},
		{[]string{"bash", "-c", "ls"}, TierAlwaysAsk},
		{[]string{"systemctl", "restart", "rootgated"}, TierAlwaysAsk},
		// extra cases
		{[]string{"busybox", "rm", "-rf", "/x"}, TierAlwaysAsk},
		{[]string{"rm", "-f", "-r", "/x"}, TierAlwaysAsk},
		{[]string{"bash", "-xc", "ls"}, TierAlwaysAsk},
		{[]string{"python3", "script.py", "-c", "x"}, TierAlwaysAsk}, // -c anywhere is inline code
		{[]string{"/tmp/x/powermode", "silent"}, TierAlwaysAsk},
		{[]string{"/usr/local/bin/powermode", "silent"}, TierAlwaysAsk}, // the floor: invoked by path is tier 3
		{[]string{"chmod", "-R", "755", "/x"}, TierAlwaysAsk},
		{[]string{"sudo", "ls"}, TierAlwaysAsk},
		{[]string{"echo", "hi"}, TierAsk},
		{[]string{"systemctl", "restart", "tg-bridge.service"}, TierAsk},
		{[]string{"env", "-S", "rm -rf /"}, TierAlwaysAsk},
		{[]string{"nice", "--bogus", "rm", "-rf", "/"}, TierAlwaysAsk},
		{[]string{"timeout", "-k", "5", "rm", "-rf", "/"}, TierAlwaysAsk},
		{[]string{"env"}, TierAlwaysAsk},
	}
	for _, tc := range tests {
		got, _ := p.Classify(tc.argv, "/home/test")
		if got != tc.want {
			t.Errorf("Classify(%q) = %v, want %v", tc.argv, got, tc.want)
		}
	}
}

func TestDenyBeatsEverything(t *testing.T) {
	p, err := parse("deny = [\"rm -rf <any>...\"]\nalways = [\"rm -rf /tmp/a\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := p.Classify([]string{"rm", "-rf", "/tmp/a"}, "/home/test"); got != TierDeny {
		t.Errorf("got %v, want deny", got)
	}
}

func TestPathPlaceholderRealpath(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/shadow", filepath.Join(home, "l")); err != nil {
		t.Fatal(err)
	}
	pat, err := ParsePattern("chmod <mode> <path:~/**>")
	if err != nil {
		t.Fatal(err)
	}
	if !pat.Match([]string{"chmod", "644", filepath.Join(home, "a")}, home) {
		t.Error("regular file under home should match")
	}
	if pat.Match([]string{"chmod", "644", filepath.Join(home, "l")}, home) {
		t.Error("symlink out of home must not match")
	}
	if pat.Match([]string{"chmod", "644", "a"}, home) {
		t.Error("relative path must not match without a cwd")
	}
}

func TestPathPlaceholderNonexistentParent(t *testing.T) {
	home := t.TempDir()
	pat, _ := ParsePattern("tee <path:~/**>")
	if !pat.Match([]string{"tee", filepath.Join(home, "new", "file")}, home) {
		t.Error("nonexistent path under home should match")
	}
	if pat.Match([]string{"tee", "/etc/passwd-new"}, home) {
		t.Error("path outside home must not match")
	}
}

func TestTrustedArgv0(t *testing.T) {
	p, err := parse("always = [\"/home/x/bin/tool arg\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	// a binary in a user-owned path is tier 3: it is not even offered for approval as tier 2
	if got, _ := p.Classify([]string{"/home/x/bin/tool", "arg"}, "/home/x"); got != TierAlwaysAsk {
		t.Errorf("binary from a user-owned path = %v, want 3", got)
	}
}

func TestLoadBadToml(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.toml")
	if err := os.WriteFile(path, []byte("always = [\n  \"powermode silent\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "line") {
		t.Fatalf("want error naming the line, got %v", err)
	}
}

func TestLoadBadPatternAndUnknownKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.toml")
	os.WriteFile(path, []byte("never_promote = [\"chmod <x>\"]\n"), 0o644)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "chmod <x>") {
		t.Errorf("want pattern error naming the pattern, got %v", err)
	}
	os.WriteFile(path, []byte("never-promote = []\n"), 0o644)
	if _, err := Load(path); err == nil {
		t.Error("unknown key must be an error")
	}
}

func copySeed(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.toml")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAppendAlways(t *testing.T) {
	path := copySeed(t)
	pat, err := ParsePattern("dnf install <pkg>...")
	if err != nil {
		t.Fatal(err)
	}
	if err := AppendAlways(path, pat, "promoted 2026-11-14 via desk"); err != nil {
		t.Fatal(err)
	}
	if err := AppendAlways(path, pat, "again"); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil {
		t.Fatalf("reload after append: %v", err)
	}
	n := 0
	for _, a := range p.Always {
		if a.Raw == pat.Raw {
			n++
		}
	}
	if n != 1 {
		t.Errorf("pattern present %d times, want 1", n)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "promoted 2026-11-14 via desk") || !strings.Contains(string(b), "# rootgate policy") {
		t.Error("comments were not preserved or the promotion comment is missing")
	}
	if got, _ := p.Classify([]string{"dnf", "install", "ripgrep"}, "/home/test"); got != TierAlways {
		t.Errorf("promoted pattern should be tier 1, got %v", got)
	}
}

func TestAppendAlwaysEmptyArray(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.toml")
	os.WriteFile(path, []byte("always = []\nnever_promote = []\n"), 0o644)
	pat, _ := ParsePattern("ls -la")
	if err := AppendAlways(path, pat, "test"); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil || len(p.Always) != 1 {
		t.Fatalf("want one always pattern, got %v, %v", p, err)
	}
}

func TestRemoveAlways(t *testing.T) {
	path := copySeed(t)
	if err := RemoveAlways(path, "powermode silent"); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range p.Always {
		if a.Raw == "powermode silent" {
			t.Error("pattern still present after remove")
		}
	}
	if len(p.Always) != 2 {
		t.Errorf("want 2 remaining always patterns, got %d", len(p.Always))
	}
	if err := RemoveAlways(path, "no such pattern"); err == nil {
		t.Error("removing an absent pattern must be an error")
	}
}

func TestFailClosedWrappers(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"env", "-C", "/etc", "tee", "shadow"},
		{"env", "--chdir=/etc", "tee", "shadow"},
		{"env", "-S", "rm -rf /"},
		{"env", "--split-string", "rm -rf /"},
		{"nice", "--bogus", "ls"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
}

func TestTier3LongOptionsAndVersionedInterpreters(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"rm", "--recur", "-f", "/"},
		{"rm", "--recursive", "/x"},
		{"chmod", "--recursive", "755", "/x"},
		{"chmod", "--recursive=755", "/x"},
		{"chown", "--recur", "root", "/x"},
		{"python3.12", "-c", "x"},
		{"perl5.36", "-e", "x"},
		{"bash5", "-c", "ls"},
		{"node18", "-e", "x"},
		{"ruby3", "-e", "x"},
		{"php8", "-r", "x"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
}

func TestTier3Launchers(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"nohup", "ls"},
		{"chroot", "/x", "ls"},
		{"xargs", "rm", "-f"},
		{"flock", "/tmp/l", "ls"},
		{"find", ".", "-exec", "rm", "{}", ";"},
		{"find", ".", "-execdir", "ls", ";"},
		{"find", ".", "-delete"},
		{"systemd-run", "ls"},
		{"script", "-c", "ls"},
		{"watch", "ls"},
		{"nsenter", "-t", "1", "ls"},
		{"unshare", "-r", "ls"},
		{"setpriv", "--reuid", "0", "ls"},
		{"runuser", "-u", "root", "ls"},
		{"doas", "ls"},
		{"busybox", "ls"},
		{"strace", "ls"},
		{"time", "ls"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
	if got, _ := p.Classify([]string{"find", ".", "-name", "x"}, "/home/test"); got != TierAsk {
		t.Errorf("plain find should stay tier 2, got %v", got)
	}
}

func TestUnresolvablePathFailsClosedForDenyAndNeverPromote(t *testing.T) {
	p := seed(t)
	home := "/home/test"
	if got, _ := p.ClassifyIn([]string{"tee", "/etc/sudoers.d/new"}, home, "/"); got != TierAlwaysAsk {
		t.Errorf("tee of a nonexistent sudoers.d file = %v, want 3", got)
	}
	if got, _ := p.ClassifyIn([]string{"tee", "sudoers.d/new"}, home, ""); got != TierAlwaysAsk {
		t.Errorf("relative path with empty cwd under a tier-3 rule = %v, want 3", got)
	}
	// always must not fail open: an unresolvable path never grants tier 1
	ap, err := parse("always = [\"tee <path:~/**>\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := ap.ClassifyIn([]string{"tee", "a"}, home, ""); got != TierAsk {
		t.Errorf("always with unresolvable path = %v, want 2", got)
	}
}

// A pattern whose Raw text does not re-parse to its words must not reach the policy file,
// and a quote or newline in the text must not break out of the TOML string.
func TestAppendAlwaysRefusesBadPattern(t *testing.T) {
	path := copySeed(t)
	before, _ := os.ReadFile(path)
	ok, _ := ParsePattern("ls")
	bad := Pattern{Words: ok.Words, Raw: "ls\" # injected"}
	if err := AppendAlways(path, bad, "x"); err == nil {
		t.Fatal("AppendAlways accepted a pattern whose text does not round-trip")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Error("file changed after a refused append")
	}
}

func TestAppendAlwaysCommentCannotInjectLines(t *testing.T) {
	path := copySeed(t)
	pat, _ := ParsePattern("ls -la")
	if err := AppendAlways(path, pat, "a\nalways = [\"rm -rf <any>...\"]"); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range p.Always {
		if a.Raw == "rm -rf <any>..." {
			t.Error("comment injected an always entry")
		}
	}
}

// Every tier-3 seed example must stay tier 3. The argv is built from each never_promote line,
// so a seed line that stops matching (or a built-in that drops one) fails here.
func TestSeedNeverPromoteStaysTier3(t *testing.T) {
	p := seed(t)
	for _, pat := range p.NeverPromote {
		argv := sampleArgv(pat.Raw)
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("never_promote %q: argv %q is tier %v, want 3", pat.Raw, argv, got)
		}
	}
}

func sampleArgv(raw string) []string {
	var argv []string
	for _, f := range strings.Fields(raw) {
		switch {
		case f == "<any>" || f == "<any>...":
			argv = append(argv, "x")
		case strings.HasPrefix(f, "<path:"):
			g := strings.TrimSuffix(strings.TrimPrefix(f, "<path:"), ">...")
			g = strings.TrimSuffix(g, ">")
			g = strings.ReplaceAll(g, "**", "a")
			g = strings.ReplaceAll(g, "*", "x")
			argv = append(argv, g)
		case strings.HasSuffix(f, "*"):
			argv = append(argv, strings.TrimSuffix(f, "*")+".ext4")
		default:
			argv = append(argv, f)
		}
	}
	return argv
}

func TestRmRecursiveFlagsTier3(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"rm", "-R", "/x"},
		{"rm", "-Rf", "/"},
		{"rm", "-fR", "/"},
		{"rm", "--rec", "/"},
		{"rm", "-r", "-f", "/"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
}

// Control, format, private-use and surrogate characters in argv or cwd can make the dialog show
// one command while another runs. Such a request is tier 3 even when an always pattern matches.
func TestHiddenCharsForceTier3(t *testing.T) {
	p, err := parse("always = [\"echo <any>...\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		argv []string
		cwd  string
	}{
		{[]string{"echo", "a‮b"}, "/"},         // right-to-left override
		{[]string{"echo", "a​b"}, "/"},         // zero-width space
		{[]string{"echo", "a\nrm -rf /"}, "/"}, // newline
		{[]string{"echo", "a\x07b"}, "/"},      // control
		{[]string{"echo", "a b"}, "/"},         // line separator
		{[]string{"echo", "x"}, "/tmp/a​b"},    // cwd
	}
	for _, c := range cases {
		if got, _ := p.ClassifyIn(c.argv, "/home/test", c.cwd); got != TierAlwaysAsk {
			t.Errorf("ClassifyIn(%q, cwd %q) = %v, want 3", c.argv, c.cwd, got)
		}
	}
	if got, _ := p.ClassifyIn([]string{"echo", "hi"}, "/home/test", "/"); got != TierAlways {
		t.Errorf("plain argv under the same always pattern = %v, want 1", got)
	}
	if _, err := GeneralizeIn([]string{"echo", "a‮b"}, "/home/test", "/"); err == nil {
		t.Error("Generalize accepted a hidden character")
	}
}

// An interpreter with no script (bare, "-", or -s) reads stdin: tier 3.
func TestInterpreterWithoutScriptIsTier3(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"bash"},
		{"sh", "-"},
		{"python3", "-s", "x"},
		{"python3"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
	if got, _ := p.Classify([]string{"bash", "script.sh"}, "/home/test"); got != TierAsk {
		t.Errorf("bash with a script should stay tier 2, got %v", got)
	}
}
