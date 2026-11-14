package policy

import "testing"

// Regression table: every case probed in the security review must stay tier 3 (or at least not
// tier 1 or 2 for the floor cases). Anything in this table that stops being tier 3 is a regression.
func TestReviewProbesStayTier3(t *testing.T) {
	p := seed(t)
	cases := [][]string{
		// probed in the review
		{"tee", "-a", "/etc/sudoers.d/x"},
		{"tee", "-a", "/etc/rootgate/policy.toml"},
		{"systemctl", "--now", "restart", "rootgated"},
		{"install", "-m0440", "a", "/etc/sudoers.d/x"},
		{"rm", "/etc/rootgate/policy.toml"},
		{"sed", "-i", "s/a/b/", "/etc/sudoers"},
		{"cp", "-t", "/etc/sudoers.d", "src"},
		{"python3", "-X", "dev", "-c", "x"},
		{"bash", "-o", "pipefail", "-c", "id"},
		// protected-path floor, whatever the command
		{"cat", "/root/.bashrc"},
		{"cat", "/etc/gshadow"},
		{"ls", "/etc/pam.d/system-auth"},
		{"dd", "if=/etc/shadow", "of=/tmp/x"},
		{"grep", "--file=/etc/shadow", "x"},
		{"cp", "/etc/shadow", "/tmp/x"},
		{"sed", "-i", "x", "/etc/ld.so.preload"},
		{"touch", "/etc/cron.d/x"},
		{"touch", "/var/spool/cron/root"},
		{"systemctl", "stop", "rootgated.service"},
		{"cat", "/usr/local/sbin/rootgated"},
		{"cat", "/usr/local/bin/rootgate-desk"},
		{"cat", "/etc/profile.d/x.sh"},
		{"cat", "/etc/environment"},
		{"cat", "/etc/polkit-1/rules.d/x"},
		{"cat", "/etc/systemd/system/rootgated.service"},
		{"env", "-C", "/etc", "tee", "shadow"},
		{"env", "-S", "rm -rf /"},
		// attached short-option values and --opt=value forms of protected paths
		{"cp", "-t/etc/sudoers.d", "x"},
		{"sort", "-o/etc/shadow", "x"},
		{"cp", "--target-directory=/etc/sudoers.d", "x"},
		{"dd", "if=x", "of=/etc/shadow"},
		{"cat", "//etc//shadow"},
		{"cat", "/etc/./shadow"},
		// dot-dot climbing toward /etc or /root
		{"cat", "x/../../etc/hostname"},
		{"cat", "../root/x"},
	}
	for _, argv := range cases {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
}

// Ordinary commands next to the protected paths are not swept into tier 3.
func TestOrdinaryCommandsUnaffected(t *testing.T) {
	p := seed(t)
	if got, _ := p.Classify([]string{"ls", "/usr/share/doc"}, "/home/test"); got != TierAsk {
		t.Errorf("ls /usr/share/doc = %v, want 2", got)
	}
	if got, _ := p.Classify([]string{"echo", "/etcetera"}, "/home/test"); got != TierAsk {
		t.Errorf("echo /etcetera = %v, want 2", got)
	}
}

// The variadic matcher skips option-looking args in block (deny / never_promote) matching.
func TestBlockPatternsSkipOptions(t *testing.T) {
	pat, err := ParsePattern("tee <path:/etc/sudoers.d/**>...")
	if err != nil {
		t.Fatal(err)
	}
	e := env{home: "/home/test", failClosed: true}
	if !matchWords(pat.Words, []string{"tee", "-a", "/etc/sudoers.d/x"}, e, true) {
		t.Error("block matching should skip -a")
	}
	if matchWords(pat.Words, []string{"tee", "-a", "/etc/sudoers.d/x"}, env{home: "/home/test"}, true) {
		t.Error("allow matching must not skip options")
	}
}

// systemctl may not touch rootgated under any name, glob, or unit suffix, and may not use the verbs
// that stop, mask, reboot or re-root the machine or the unit.
func TestSystemctlSelfProtection(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"systemctl", "stop", "rootg*"},
		{"systemctl", "stop", "rootg?ted"},
		{"systemctl", "stop", "[r]ootgated"},
		{"systemctl", "stop", "rootgated.socket"},
		{"systemctl", "status", "rootgated.target"},
		{"systemctl", "stop", "rootgated.timer"},
		{"systemctl", "stop", "rootgated@x.service"},
		{"systemctl", "--root=/x", "restart", "foo"},
		{"systemctl", "--runtime", "status", "x"},
		{"systemctl", "isolate", "rescue.target"},
		{"systemctl", "kill", "sshd"},
		{"systemctl", "mask", "sshd"},
		{"systemctl", "daemon-reexec"},
		{"systemctl", "switch-root", "/sysroot"},
		{"systemctl", "poweroff"},
		{"systemctl", "reboot"},
		{"systemctl", "halt"},
		{"systemctl", "kexec"},
		{"systemctl", "edit", "sshd"},
		{"systemctl", "set-property", "sshd", "MemoryMax=1G"},
		{"systemctl", "revert", "sshd"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
	if got, _ := p.Classify([]string{"systemctl", "status", "sshd"}, "/home/test"); got != TierAsk {
		t.Errorf("systemctl status sshd = %v, want 2", got)
	}
}

// The working directory itself is not a protected path, and /root only counts as a component:
// /rootgate is not /root.
func TestRootgateCwdAndNamesNotProtected(t *testing.T) {
	p, err := parse("always = [\"false\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := p.ClassifyIn([]string{"false"}, "/home/x", "/home/x/projects/rootgate/cmd/rootgate"); got != TierAlways {
		t.Errorf("bare command from a rootgate directory = %v, want 1", got)
	}
	if got, _ := p.ClassifyIn([]string{"cat", "/home/x/rootgate/README.md"}, "/home/x", "/"); got != TierAsk {
		t.Errorf("/home/x/rootgate/README.md = %v, want 2", got)
	}
	if got, _ := p.ClassifyIn([]string{"cat", "/root/x"}, "/home/x", "/"); got != TierAlwaysAsk {
		t.Errorf("/root/x = %v, want 3", got)
	}
}

// Second-round floor paths: each probe is tier 3 whatever the command.
func TestSecondRoundFloorPaths(t *testing.T) {
	p := seed(t)
	for _, path := range []string{
		"/etc/sudo.conf", "/etc/sudoers.d/x", "/etc/nsswitch.conf", "/etc/bashrc", "/etc/zshrc",
		"/etc/zprofile", "/etc/ssh/sshd_config", "/etc/udev/rules.d/x.rules", "/etc/modprobe.d/x.conf",
		"/etc/modules-load.d/x.conf", "/etc/selinux/config", "/etc/xdg/autostart/x.desktop",
		"/etc/X11/xorg.conf", "/etc/fstab", "/etc/crypttab", "/etc/hosts.allow", "/etc/login.defs",
		"/usr/lib/systemd/system/x.service", "/lib/systemd/system/x.service", "/etc/tmpfiles.d/x.conf",
		"/usr/lib/tmpfiles.d/x.conf", "/var/log/rootgate/requests.jsonl", "/run/rootgate/request.sock",
		"/usr/local/sbin/anything", "/usr/local/bin/powermode", "/usr/local/bin/rootgate-desk",
		"/usr/share/polkit-1/rules.d/x.rules", "/boot/grub2/grub.cfg", "/dev/sda", "/dev/nvme0n1",
		"/dev/mem", "/proc/sys/kernel/randomize_va_space", "/sys/kernel/x",
	} {
		if got, _ := p.Classify([]string{"cat", path}, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("cat %s = %v, want 3", path, got)
		}
	}
	if got, _ := p.Classify([]string{"ls", "/usr/share/doc"}, "/home/test"); got != TierAsk {
		t.Errorf("ls /usr/share/doc = %v, want 2", got)
	}
}
