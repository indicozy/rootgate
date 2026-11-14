package packaging

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A daemon restart must not kill running root commands: KillMode=process.
func TestUnitKeepsCommandsOnRestart(t *testing.T) {
	b, err := os.ReadFile("rootgated.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "KillMode=process") {
		t.Error("rootgated.service must set KillMode=process")
	}
}

// install.sh is a root build of one commit: the hash is its argument, the tree is an archive of
// that commit in a root-owned temp dir under /var/tmp, and the Go toolchain runs in a closed
// environment with no network. Checked as text: the script is never run by tests.
func TestInstallBuildsFromCommit(t *testing.T) {
	b, err := os.ReadFile("../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		`"${1:-}"`,
		"/var/tmp",
		"mktemp -d",
		"safe.directory",
		"archive",
		"env -i",
		"PATH=/usr/bin:/bin",
		"HOME=\"$WORK\"",
		"GOENV=off",
		"GOFLAGS=-mod=vendor",
		"GOPROXY=off",
		"GOTOOLCHAIN=local",
		"GOCACHE=",
		"CGO_ENABLED=0",
		"/usr/bin/go",
		"sha256sum",
		"rm -rf \"$WORK\"",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("install.sh lacks %q", want)
		}
	}
	if strings.Contains(s, "sudo -u") {
		t.Error("the build must be root-owned: no sudo -u steps")
	}
}

// The vendor tree is committed, so the root build needs no network.
func TestVendorCommitted(t *testing.T) {
	if _, err := os.Stat("../vendor/modules.txt"); err != nil {
		t.Errorf("vendor/ is not committed: %v", err)
	}
}

// Without sudo the script exits at once, before touching anything.
func TestInstallRefusesWithoutSudo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	out, err := exec.Command("sh", "../install.sh").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "run with sudo") {
		t.Errorf("install.sh without sudo: err %v, out %q", err, out)
	}
}
