package policy

import "testing"

// Allow always needs every non-option operand to be absolute, typed (<pkg>, <unit>, <mode>), or a
// known subcommand word. A bare or relative operand depends on the directory the request ran in.
func TestBareOperandsRefused(t *testing.T) {
	for _, argv := range [][]string{
		{"cp", "evil", "/usr/local/bin/x"},
		{"chmod", "4755", "foo"},
		{"echo", "hi"},
		{"cat", "--color=always"},
	} {
		if _, err := GeneralizeIn(argv, "/home/test", "/"); err == nil {
			t.Errorf("GeneralizeIn(%q): want refusal (bare operand)", argv)
		}
	}
}

func TestTypedAndSubcommandOperandsAllowed(t *testing.T) {
	for _, argv := range [][]string{
		{"dnf", "install", "ripgrep"},
		{"dnf", "upgrade"},
		{"systemctl", "restart", "tg-bridge.service"},
		{"chmod", "600", "/etc/example.conf"},
	} {
		if _, err := GeneralizeIn(argv, "/home/test", "/"); err != nil {
			t.Errorf("GeneralizeIn(%q): %v", argv, err)
		}
	}
}

// Without the request's working directory nothing can be checked: refuse.
func TestEmptyCwdRefused(t *testing.T) {
	if _, err := GeneralizeIn([]string{"dnf", "install", "ripgrep"}, "/home/test", ""); err == nil {
		t.Error("empty cwd must be refused")
	}
}

// A subcommand word is exempt only for the command it belongs to.
func TestSubcommandWordScopedToCommand(t *testing.T) {
	for _, argv := range [][]string{
		{"cp", "install", "/usr/local/bin/x"},
		{"chmod", "restart", "/x"},
	} {
		if _, err := GeneralizeIn(argv, "/home/test", "/"); err == nil {
			t.Errorf("GeneralizeIn(%q): want refusal (subcommand word of another command)", argv)
		}
	}
	for _, argv := range [][]string{
		{"dnf", "install", "ripgrep"},
		{"systemctl", "restart", "tg-bridge.service"},
	} {
		if _, err := GeneralizeIn(argv, "/home/test", "/"); err != nil {
			t.Errorf("GeneralizeIn(%q): %v", argv, err)
		}
	}
}

// chmod's mode stays literal in a promoted pattern: approving chmod 644 must not allow 4777.
func TestChmodModeStaysLiteral(t *testing.T) {
	g, err := GeneralizeIn([]string{"chmod", "644", "/etc/example.conf"}, "/home/test", "/")
	if err != nil {
		t.Fatal(err)
	}
	if g.Raw != "chmod 644 /etc/example.conf" {
		t.Errorf("Raw = %q, want the mode literal", g.Raw)
	}
	if g.Match([]string{"chmod", "4777", "/etc/example.conf"}, "/home/test") {
		t.Error("a promoted chmod 644 must not match chmod 4777")
	}
}
