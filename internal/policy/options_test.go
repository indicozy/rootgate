package policy

import (
	"strings"
	"testing"
)

// Options of a table command are promoted only from an allowlist per command. Anything else, the
// options that point the tool at other configuration, repositories, roots or caches included, is
// refused with the reason.
func TestRefusedOptionsNotPromotable(t *testing.T) {
	for _, argv := range [][]string{
		{"dnf", "install", "--setopt=reposdir=rel", "ripgrep"},
		{"dnf", "install", "--config=x", "ripgrep"},
		{"dnf", "-c", "x", "install", "ripgrep"},
		{"dnf", "--installroot=/x", "install", "ripgrep"},
		{"dnf", "install", "--repofrompath=a,b", "ripgrep"},
		{"dnf", "install", "--enablerepo=x", "ripgrep"},
		{"dnf", "install", "--disablerepo=x", "ripgrep"},
		{"dnf", "-C", "install", "ripgrep"},
		{"dnf", "--cacheonly", "install", "ripgrep"},
		{"dnf", "--forcearch=x", "install", "ripgrep"},
		{"dnf5", "--setopt=reposdir=rel", "repolist"},
		{"systemctl", "--machine=x", "restart", "tg-bridge.service"},
		{"systemctl", "--user", "restart", "tg-bridge.service"},
		{"flatpak", "install", "--user", "org.gnome.Calculator"},
		{"flatpak", "install", "--installation=x", "org.gnome.Calculator"},
	} {
		_, err := GeneralizeIn(argv, "/home/test", "/")
		if err == nil {
			t.Errorf("GeneralizeIn(%q): want refusal", argv)
			continue
		}
		if !strings.Contains(err.Error(), "can change what") || !strings.Contains(err.Error(), "can't be allowed always") {
			t.Errorf("GeneralizeIn(%q): reason %q should say the option can change what the command does", argv, err)
		}
	}
}

func TestAllowedOptionsPromote(t *testing.T) {
	for _, c := range []struct {
		argv []string
		raw  string
	}{
		{[]string{"dnf", "install", "-y", "ripgrep"}, "dnf install -y <pkg>..."},
		{[]string{"dnf", "install", "--assumeyes", "--refresh", "ripgrep"}, "dnf install --assumeyes --refresh <pkg>..."},
		{[]string{"dnf", "install", "-q", "--best", "--nodocs", "ripgrep"}, "dnf install -q --best --nodocs <pkg>..."},
		{[]string{"dnf", "install", "--allowerasing", "ripgrep"}, "dnf install --allowerasing <pkg>..."},
		{[]string{"systemctl", "restart", "--now", "tg-bridge.service"}, "systemctl restart --now tg-bridge.service"},
		{[]string{"systemctl", "restart", "--no-block", "tg-bridge.service"}, "systemctl restart --no-block tg-bridge.service"},
		{[]string{"flatpak", "install", "--system", "-y", "org.gnome.Calculator"}, "flatpak install --system -y <pkg>..."},
		{[]string{"flatpak", "install", "--noninteractive", "org.gnome.Calculator"}, "flatpak install --noninteractive <pkg>..."},
	} {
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

// An allowed option is allowed on its own command only: --now is not a dnf option.
func TestOptionAllowlistScopedToCommand(t *testing.T) {
	if _, err := GeneralizeIn([]string{"dnf", "install", "--now", "ripgrep"}, "/home/test", "/"); err == nil {
		t.Error("dnf must not allow the systemctl option --now")
	}
	if _, err := GeneralizeIn([]string{"flatpak", "install", "--refresh", "org.x"}, "/home/test", "/"); err == nil {
		t.Error("flatpak must not allow the dnf option --refresh")
	}
}
