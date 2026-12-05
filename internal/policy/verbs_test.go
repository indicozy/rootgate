package policy

import "testing"

// Known subcommands, scoped per command, keep their operands by the kind the table declares.
func TestKnownVerbsGeneralize(t *testing.T) {
	cases := []struct {
		argv []string
		raw  string
	}{
		{[]string{"dnf", "repolist"}, "dnf repolist"},
		{[]string{"dnf", "check-update"}, "dnf check-update"},
		{[]string{"dnf", "makecache"}, "dnf makecache"},
		{[]string{"dnf", "autoremove"}, "dnf autoremove"},
		{[]string{"dnf", "distro-sync"}, "dnf distro-sync"},
		{[]string{"dnf", "info", "ripgrep"}, "dnf info <pkg>..."},
		{[]string{"dnf", "list", "fd-find"}, "dnf list <pkg>..."},
		{[]string{"dnf", "search", "rg"}, "dnf search <pkg>..."},
		{[]string{"dnf", "repoquery", "ripgrep"}, "dnf repoquery <pkg>..."},
		{[]string{"dnf", "clean", "all"}, "dnf clean all"},
		{[]string{"dnf", "-y", "install", "ripgrep"}, "dnf -y install <pkg>..."},
		{[]string{"dnf5", "repolist"}, "dnf5 repolist"},
		{[]string{"systemctl", "is-active", "tg-bridge.service"}, "systemctl is-active tg-bridge.service"},
		{[]string{"systemctl", "daemon-reload"}, "systemctl daemon-reload"},
		{[]string{"flatpak", "install", "org.gnome.Calculator"}, "flatpak install <pkg>..."},
		{[]string{"flatpak", "list"}, "flatpak list"},
	}
	for _, c := range cases {
		g, err := GeneralizeIn(c.argv, "/home/test", "/")
		if err != nil {
			t.Errorf("GeneralizeIn(%q): %v", c.argv, err)
			continue
		}
		if g.Raw != c.raw {
			t.Errorf("GeneralizeIn(%q).Raw = %q, want %q", c.argv, g.Raw, c.raw)
		}
	}
}

// Everything the table does not allow stays refused, with the reason in plain words.
func TestKnownVerbsRefused(t *testing.T) {
	for _, argv := range [][]string{
		{"dnf", "bogus"},
		{"dnf", "repolist", "extra"},
		{"dnf", "check-update", "ripgrep"},
		{"dnf", "clean", "/x"},
		{"dnf", "history", "list"},
		{"dnf", "info", "./x.rpm"},
		{"systemctl", "daemon-reload", "x"},
		{"flatpak", "run", "org.x"},
		{"flatpak", "install", "./x.flatpakref"},
		{"systemctl", "restart", "user@1000.service"},
	} {
		if _, err := GeneralizeIn(argv, "/home/test", "/"); err == nil {
			t.Errorf("GeneralizeIn(%q): want refusal", argv)
		}
	}
	_, err := GeneralizeIn([]string{"dnf", "bogus"}, "/home/test", "/")
	if err == nil || err.Error() != "bogus is not a known dnf subcommand" {
		t.Errorf("unknown dnf subcommand: reason %v", err)
	}
}

// The subcommand table is scoped: a verb of one command is not a verb of another.
func TestVerbScopedToCommand(t *testing.T) {
	if _, err := GeneralizeIn([]string{"cp", "repolist", "/usr/local/bin/x"}, "/home/test", "/"); err == nil {
		t.Error("cp repolist: a dnf verb must not be exempt for cp")
	}
	if _, err := GeneralizeIn([]string{"flatpak", "restart", "x"}, "/home/test", "/"); err == nil {
		t.Error("flatpak restart: a systemctl verb must not be exempt for flatpak")
	}
}
