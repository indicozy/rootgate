package policy

import "testing"

// Programs that run code, shell out, or edit files from a script are tier 3 whatever their args.
func TestInlineRunnersAlwaysTier3(t *testing.T) {
	p := seed(t)
	for _, name := range []string{
		"awk", "gawk", "mawk", "nawk", "gdb", "lldb", "tclsh", "wish", "expect", "pypy3", "lua5.4",
		"luajit", "R", "Rscript", "irb", "guile", "jshell", "vi", "vim", "nvim", "ex", "ed", "emacs",
		"less", "more", "man", "git", "ssh", "scp", "rsync",
	} {
		if got, _ := p.Classify([]string{name, "/usr/share/doc/x"}, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("%s: %v, want 3", name, got)
		}
	}
}

func TestTarConditional(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"tar", "--to-command=sh", "-xf", "/usr/share/doc/a.tar"},
		{"tar", "--checkpoint-action=exec=id", "-cf", "/usr/share/doc/a.tar", "x"},
		{"tar", "-I", "cmd", "-xf", "/usr/share/doc/a.tar"},
		{"tar", "-Icmd", "-xf", "/usr/share/doc/a.tar"},
		{"tar", "--use-compress-program=cmd", "-xf", "/usr/share/doc/a.tar"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
	if got, _ := p.Classify([]string{"tar", "-tf", "/usr/share/doc/a.tar"}, "/home/test"); got != TierAsk {
		t.Errorf("plain tar listing = %v, want 2", got)
	}
}

func TestZipConditional(t *testing.T) {
	p := seed(t)
	if got, _ := p.Classify([]string{"zip", "-TT", "cmd", "/usr/share/doc/a.zip"}, "/home/test"); got != TierAlwaysAsk {
		t.Errorf("zip -TT = %v, want 3", got)
	}
	if got, _ := p.Classify([]string{"zip", "/usr/share/doc/a.zip", "/usr/share/doc/x"}, "/home/test"); got != TierAsk {
		t.Errorf("plain zip = %v, want 2", got)
	}
}

// sed with an e, w or W command, or in-place editing, is tier 3. A file operand is not a script.
func TestSedScriptsAndInPlace(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"sed", "-i", "s/a/b/", "/usr/share/doc/x"},
		{"sed", "--in-place=bak", "p", "/usr/share/doc/x"},
		{"sed", "-i.bak", "p", "/usr/share/doc/x"},
		{"sed", "1e", "id", "/usr/share/doc/x"},
		{"sed", "1e id", "/usr/share/doc/x"},
		{"sed", "s/a/b/w /tmp/x", "/usr/share/doc/x"},
		{"sed", "-e", "W /tmp/x", "/usr/share/doc/x"},
		{"sed", "-f", "/tmp/script", "/usr/share/doc/x"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
	if got, _ := p.Classify([]string{"sed", "-n", "p", "/usr/share/doc/x"}, "/home/test"); got != TierAsk {
		t.Errorf("sed -n p = %v, want 2", got)
	}
}
