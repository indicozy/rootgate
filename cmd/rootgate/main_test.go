package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rootgate/internal/daemon"
	"rootgate/internal/proto"
)

type harness struct {
	dir  string
	cfg  daemon.Config
	sock string
}

// startDaemon runs an in-process daemon and points the CLI at it through ROOTGATE_SOCKET.
func startDaemon(t *testing.T, policy string) harness {
	t.Helper()
	dir, err := os.MkdirTemp("", "rgc") // short path for unix socket names
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	pol := filepath.Join(dir, "policy.toml")
	os.WriteFile(pol, []byte(policy), 0o644)
	cfg := daemon.Config{
		RequestSock:  filepath.Join(dir, "r.sock"),
		ApproverSock: filepath.Join(dir, "a.sock"),
		PolicyPath:   pol,
		LogPath:      filepath.Join(dir, "log.jsonl"),
		OwnerUID:     os.Getuid(),
		OwnerHome:    dir,
		Deadline:     5 * time.Second,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Serve(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
	t.Setenv("ROOTGATE_SOCKET", cfg.RequestSock)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if c, err := net.Dial("unix", cfg.RequestSock); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon did not start")
		}
	}
	return harness{dir: dir, cfg: cfg, sock: cfg.RequestSock}
}

// approve connects a desk approver. It answers the first prompt with answer, or does nothing if answer is "".
func approve(t *testing.T, h harness, answer string) (stop func()) {
	t.Helper()
	c, err := net.Dial("unix", h.cfg.ApproverSock)
	if err != nil {
		t.Fatal(err)
	}
	proto.Encode(c, proto.Msg{Type: "hello", Channel: "desk"})
	dec := proto.NewDecoder(c)
	// hello is handled asynchronously: wait until the daemon counts the approver
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if out, _, _ := capture(t, []string{"doctor"}, h); approverRegistered(strings.Split(out, "\n")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("approver never registered")
		}
	}
	go func() {
		for {
			var m proto.Msg
			if err := dec.Decode(&m); err != nil {
				return
			}
			if m.Type == "prompt" && answer != "" {
				proto.Encode(c, proto.Msg{Type: "answer", ID: m.ID, Answer: answer})
			}
		}
	}()
	return func() { c.Close() }
}

func capture(t *testing.T, args []string, h harness) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(""), &out, &errb)
	return out.String(), errb.String(), code
}

func TestExitCodePassthrough(t *testing.T) {
	h := startDaemon(t, "always = [\"false\"]\n")
	_, _, code := capture(t, []string{"false"}, h)
	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}
}

func TestOutputAndWaitingLine(t *testing.T) {
	h := startDaemon(t, "")
	stop := approve(t, h, "once")
	defer stop()
	out, errs, code := capture(t, []string{"--cwd", h.dir, "--", "echo", "hi"}, h)
	if out != "hi\n" || code != 0 {
		t.Errorf("out %q code %d stderr %q", out, code, errs)
	}
	if !strings.Contains(errs, "rootgate: waiting for approval (desk), request ") {
		t.Errorf("missing waiting line in %q", errs)
	}
}

func TestDeniedByOwner(t *testing.T) {
	h := startDaemon(t, "")
	stop := approve(t, h, "deny")
	defer stop()
	_, errs, code := capture(t, []string{"--cwd", h.dir, "echo", "x"}, h)
	if code != 126 || !strings.Contains(errs, "rootgate: denied by owner") {
		t.Errorf("code %d stderr %q", code, errs)
	}
}

func TestRefusedByPolicy(t *testing.T) {
	h := startDaemon(t, "deny = [\"false\"]\n")
	_, errs, code := capture(t, []string{"false"}, h)
	if code != 126 || !strings.Contains(errs, "rootgate: refused by policy") {
		t.Errorf("code %d stderr %q", code, errs)
	}
}

func TestTimeoutMessage(t *testing.T) {
	h := startDaemon(t, "")
	stop := approve(t, h, "")
	defer stop()
	_, errs, code := capture(t, []string{"--timeout", "1", "--cwd", h.dir, "echo", "x"}, h)
	if code != 126 || !strings.Contains(errs, "rootgate: no answer in 1s") {
		t.Errorf("code %d stderr %q", code, errs)
	}
}

func TestNoApproverMessage(t *testing.T) {
	h := startDaemon(t, "")
	_, errs, code := capture(t, []string{"--cwd", h.dir, "echo", "x"}, h)
	if code != 126 || !strings.Contains(errs, "rootgate: no way to ask the owner right now") {
		t.Errorf("code %d stderr %q", code, errs)
	}
}

func TestDaemonDown(t *testing.T) {
	t.Setenv("ROOTGATE_SOCKET", filepath.Join(t.TempDir(), "missing.sock"))
	var out, errb bytes.Buffer
	code := run([]string{"true"}, strings.NewReader(""), &out, &errb)
	if code != 127 || !strings.Contains(errb.String(), "rootgated is not running (systemctl status rootgated)") {
		t.Errorf("code %d stderr %q", code, errb.String())
	}
}

// "--" ends option parsing, so "list" is a command, not the list subcommand.
func TestDoubleDashListIsCommand(t *testing.T) {
	h := startDaemon(t, "always = [\"list\"]\n")
	// no binary named list exists, so it is not tier 1: the request waits for an approver rather
	// than running; what matters is that it is a command request, not the list subcommand
	out, errs, code := capture(t, []string{"--", "list"}, h)
	if out != "" || !strings.Contains(errs, "waiting for approval") || strings.Contains(errs, "tier 1") {
		t.Errorf("code %d out %q stderr %q", code, out, errs)
	}
}

func TestListSubcommand(t *testing.T) {
	h := startDaemon(t, "always = [\"powermode default\"]\n")
	out, _, code := capture(t, []string{"list"}, h)
	if code != 0 || !strings.Contains(out, "tier 1  powermode default") {
		t.Errorf("code %d out %q", code, out)
	}
}

func TestReloadAndRemoveSubcommands(t *testing.T) {
	h := startDaemon(t, "always = [\"true\"]\n")
	if _, _, code := capture(t, []string{"reload"}, h); code != 0 {
		t.Errorf("reload exit %d", code)
	}
	if _, _, code := capture(t, []string{"remove", "true"}, h); code != 0 {
		t.Errorf("remove exit %d", code)
	}
	b, _ := os.ReadFile(h.cfg.PolicyPath)
	if strings.Contains(string(b), "\"true\"") {
		t.Errorf("policy still has true:\n%s", b)
	}
}

func TestLogSubcommand(t *testing.T) {
	h := startDaemon(t, "always = [\"true\"]\n")
	capture(t, []string{"true"}, h)
	out, _, code := capture(t, []string{"log", "-n", "5"}, h)
	if code != 0 || !strings.Contains(out, "argv=true") {
		t.Errorf("code %d out %q", code, out)
	}
}

func TestDoctorFailsWithoutDesk(t *testing.T) {
	h := startDaemon(t, "")
	out, _, code := capture(t, []string{"doctor"}, h)
	if code != 1 || !strings.Contains(out, "FAIL no desk approver") {
		t.Errorf("code %d out %q", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	h := startDaemon(t, "")
	if _, _, code := capture(t, nil, h); code != 2 {
		t.Errorf("no args: exit %d, want 2", code)
	}
	if _, _, code := capture(t, []string{"--bogus", "x"}, h); code != 2 {
		t.Errorf("unknown flag: exit %d, want 2", code)
	}
	// "always" is not a subcommand any more: it is an ordinary command that needs approval
	if _, errs, code := capture(t, []string{"always", "1"}, h); code != 126 || !strings.Contains(errs, "no way to ask") {
		t.Errorf("always ID: exit %d stderr %q, want a plain command refused for lack of approver", code, errs)
	}
}

// approverRegistered reports whether a doctor line says an approver is connected. Note that
// "FAIL no desk approver connected" must not count.
func approverRegistered(lines []string) bool {
	for _, l := range lines {
		if strings.Contains(l, "desk approver connected and active") || strings.Contains(l, "but not active") {
			return true
		}
	}
	return false
}
