package daemon_test

import (
	"os"
	"path/filepath"
	"testing"

	"rootgate/internal/policy"
	"rootgate/internal/proto"
)

// The program sees the name it was started under as argv[0]. sh is bash here: run under the
// name "sh" it reports "sh" as $0, not the resolved path it was executed from.
func TestArgv0IsTheWrittenName(t *testing.T) {
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"sh", "-c", `printf %s "$0"`}, Cwd: cwdOf(t)})
	pr := a.until(t, "prompt")
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "once"})
	r := wait(t, ch)
	if r.out != "sh" {
		t.Errorf("argv[0] = %q, want sh", r.out)
	}
}

// A name that links to a dangerous program is prompted as tier 3, not tier 2. The link lives in
// the secure dir, not the cwd: a link in the cwd is tier 3 for another reason.
func TestSymlinkedDangerousNamePromptsTier3(t *testing.T) {
	bindir := cwdOf(t)
	saved := policy.SecureDirs
	policy.SecureDirs = []string{bindir}
	t.Cleanup(func() { policy.SecureDirs = saved })
	if err := os.Symlink("/usr/bin/rm", filepath.Join(bindir, "harmless")); err != nil {
		t.Fatal(err)
	}
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"harmless", "-r", "x"}, Cwd: cwdOf(t)})
	pr := a.until(t, "prompt")
	if pr.Tier != 3 {
		t.Errorf("prompt tier = %d, want 3", pr.Tier)
	}
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "deny"})
	wait(t, ch)
}
