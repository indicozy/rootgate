package daemon_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rootgate/internal/broker"
	"rootgate/internal/daemon"
	"rootgate/internal/policy"
	"rootgate/internal/proto"
)

type env struct {
	cfg daemon.Config
	dir string
}

// start runs Serve in-process with temp sockets, policy and log. mod may change the config.
func start(t *testing.T, policyText string, mod func(*daemon.Config)) env {
	t.Helper()
	dir, err := os.MkdirTemp("", "rgd") // short path: unix socket names are limited to ~108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	pol := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(pol, []byte(policyText), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := daemon.Config{
		RequestSock:  filepath.Join(dir, "r.sock"),
		ApproverSock: filepath.Join(dir, "a.sock"),
		PolicyPath:   pol,
		LogPath:      filepath.Join(dir, "log", "requests.jsonl"),
		OwnerUID:     os.Getuid(),
		OwnerHome:    dir,
		Deadline:     5 * time.Second,
	}
	if mod != nil {
		mod(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Serve(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Serve did not return after cancel")
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for {
		// both sockets: Serve opens the approver socket after the request socket
		c, err := net.Dial("unix", cfg.RequestSock)
		if err == nil {
			c.Close()
			if a, err := net.Dial("unix", cfg.ApproverSock); err == nil {
				a.Close()
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return env{cfg: cfg, dir: dir}
}

func dial(t *testing.T, sock string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

type runResult struct {
	out  string
	exit proto.Msg
	seen []proto.Msg
}

// startRun sends a run request and collects its output until the exit message. The result is
// delivered on the returned channel; the connection is returned so a test can close it early.
func startRun(t *testing.T, e env, m proto.Msg) (<-chan runResult, net.Conn) {
	t.Helper()
	c := dial(t, e.cfg.RequestSock)
	m.Type = "run"
	// a refused client may already be gone when we write; its reply is still read below
	if err := proto.Encode(c, m); err != nil {
		t.Logf("write: %v (the daemon may have refused before reading)", err)
	}
	ch := make(chan runResult, 1)
	go func() {
		var r runResult
		dec := proto.NewDecoder(c)
		for {
			var x proto.Msg
			if err := dec.Decode(&x); err != nil {
				ch <- r
				return
			}
			r.seen = append(r.seen, x)
			switch x.Type {
			case "out":
				r.out += string(x.Data)
			case "exit", "result":
				r.exit = x
				ch <- r
				return
			}
		}
	}()
	return ch, c
}

func wait(t *testing.T, ch <-chan runResult) runResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("request did not finish")
	}
	return runResult{}
}

type approver struct {
	c   net.Conn
	dec *proto.Decoder
}

func connectApprover(t *testing.T, e env, channel string) *approver {
	t.Helper()
	c := dial(t, e.cfg.ApproverSock)
	if err := proto.Encode(c, proto.Msg{Type: "hello", Channel: channel}); err != nil {
		t.Fatal(err)
	}
	a := &approver{c: c, dec: proto.NewDecoder(c)}
	// hello is handled asynchronously: wait until the daemon counts this approver
	deadline := time.Now().Add(3 * time.Second)
	for {
		r := control(t, e, proto.Msg{Type: "doctor"})
		if approverRegistered(r.Lines) {
			return a
		}
		if time.Now().After(deadline) {
			t.Fatal("approver never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (a *approver) send(t *testing.T, m proto.Msg) {
	t.Helper()
	if err := proto.Encode(a.c, m); err != nil {
		t.Fatal(err)
	}
}

// until reads messages until one of type typ arrives.
func (a *approver) until(t *testing.T, typ string) proto.Msg {
	t.Helper()
	a.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		var m proto.Msg
		if err := a.dec.Decode(&m); err != nil {
			t.Fatalf("waiting for %q: %v", typ, err)
		}
		if m.Type == typ {
			return m
		}
	}
}

func cwdOf(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func TestTier1RunsWithoutPrompt(t *testing.T) {
	e := start(t, "always = [\"true\"]\n", nil)
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"true"}, Cwd: cwdOf(t)})
	r := wait(t, ch) // no approver is connected: a prompt would fail with "no way to ask"
	if r.exit.Code == nil || *r.exit.Code != 0 || r.exit.Reason != "ok" {
		t.Errorf("exit = %+v", r.exit)
	}
}

func TestTier2PromptOnceRuns(t *testing.T) {
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"echo", "hi"}, Cwd: cwdOf(t)})
	pr := a.until(t, "prompt")
	// a bare operand ("hi") cannot be allowed always: no pattern is offered
	if pr.AlwaysPattern != "" || pr.Tier != 2 {
		t.Errorf("prompt = %+v", pr)
	}
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "once"})
	r := wait(t, ch)
	if r.out != "hi\n" || r.exit.Code == nil || *r.exit.Code != 0 {
		t.Errorf("out %q exit %+v", r.out, r.exit)
	}
}

func TestAlwaysPromotes(t *testing.T) {
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	cwd := cwdOf(t)
	// absolute operands only: a bare word would not be promotable
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"/usr/bin/true"}, Cwd: cwd})
	pr := a.until(t, "prompt")
	if pr.AlwaysPattern != "/usr/bin/true" {
		t.Fatalf("always pattern = %q", pr.AlwaysPattern)
	}
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "always"})
	if r := wait(t, ch); r.exit.Code == nil || *r.exit.Code != 0 {
		t.Fatalf("first run exit %+v", r.exit)
	}
	b, _ := os.ReadFile(e.cfg.PolicyPath)
	if !strings.Contains(string(b), `"/usr/bin/true"`) {
		t.Fatalf("policy not updated:\n%s", b)
	}
	// second identical request: tier 1 now, no prompt. A prompt would time out after 5s.
	ch2, _ := startRun(t, e, proto.Msg{Argv: []string{"/usr/bin/true"}, Cwd: cwd})
	if r := wait(t, ch2); r.exit.Reason != "ok" || r.exit.Code == nil || *r.exit.Code != 0 {
		t.Errorf("second run exit %+v", r.exit)
	}
}

func TestDenyByApprover(t *testing.T) {
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"echo", "no"}, Cwd: cwdOf(t)})
	pr := a.until(t, "prompt")
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "deny"})
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || r.exit.Reason != "denied" {
		t.Errorf("exit = %+v", r.exit)
	}
	if strings.Contains(r.out, "no") {
		t.Errorf("denied command produced output %q", r.out)
	}
}

func TestDenyByPolicy(t *testing.T) {
	e := start(t, "deny = [\"false\"]\n", nil)
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"false"}, Cwd: cwdOf(t)})
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || r.exit.Reason != "denied" {
		t.Errorf("exit = %+v", r.exit)
	}
}

// Review Focus 3: the CLI goes away while waiting. The prompt is withdrawn, a late answer is
// refused, and the command never runs.
func TestClientDisconnectWithdraws(t *testing.T) {
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	mark := filepath.Join(cwdOf(t), "MARK")
	_, c := startRun(t, e, proto.Msg{Argv: []string{"touch", mark}, Cwd: filepath.Dir(mark)})
	pr := a.until(t, "prompt")
	c.Close()
	w := a.until(t, "withdraw")
	if w.Outcome != "cancelled" || w.ID != pr.ID {
		t.Errorf("withdraw = %+v", w)
	}
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "once"})
	ack := a.until(t, "ack")
	if ack.OK == nil || *ack.OK || !strings.Contains(ack.Error, "already answered") {
		t.Errorf("late answer ack = %+v", ack)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(mark); err == nil {
		t.Error("command ran after the client went away")
	}
}

func TestWrongUIDRefused(t *testing.T) {
	e := start(t, "always = [\"true\"]\n", func(c *daemon.Config) { c.OwnerUID = os.Getuid() + 1 })
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"true"}, Cwd: cwdOf(t)})
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || r.exit.Msg != "not allowed" {
		t.Errorf("exit = %+v", r.exit)
	}
}

// Review Focus 5: a bad policy after a hand edit keeps the last good policy on reload.
func TestReloadKeepsGoodPolicy(t *testing.T) {
	e := start(t, "always = [\"true\"]\n", nil)
	if err := os.WriteFile(e.cfg.PolicyPath, []byte("always = [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := dial(t, e.cfg.RequestSock)
	proto.Encode(c, proto.Msg{Type: "reload"})
	var m proto.Msg
	if err := proto.NewDecoder(c).Decode(&m); err != nil {
		t.Fatal(err)
	}
	if m.Type != "result" || m.OK == nil || *m.OK || m.Error == "" {
		t.Errorf("reload result = %+v", m)
	}
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"true"}, Cwd: cwdOf(t)})
	if r := wait(t, ch); r.exit.Code == nil || *r.exit.Code != 0 {
		t.Errorf("good policy lost after bad reload: %+v", r.exit)
	}
}

func TestEnvIsScrubbed(t *testing.T) {
	e := start(t, "always = [\"printenv\"]\n", nil)
	ch, _ := startRun(t, e, proto.Msg{
		Argv: []string{"printenv"}, Cwd: cwdOf(t),
		Env: map[string]string{"LANG": "C", "FOO": "secret"},
	})
	r := wait(t, ch)
	if strings.Contains(r.out, "FOO") || strings.Contains(r.out, "secret") {
		t.Errorf("caller variables leaked into the command:\n%s", r.out)
	}
	for _, want := range []string{"LANG=C", "HOME=/root", "PATH=/usr/local/sbin:"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("missing %s in:\n%s", want, r.out)
		}
	}
}

func TestDeadlineTimesOut(t *testing.T) {
	e := start(t, "", func(c *daemon.Config) { c.Deadline = 500 * time.Millisecond })
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"echo", "x"}, Cwd: cwdOf(t)})
	a.until(t, "prompt")
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || r.exit.Reason != "timeout" {
		t.Errorf("exit = %+v", r.exit)
	}
	if w := a.until(t, "withdraw"); w.Outcome != "timeout" {
		t.Errorf("withdraw outcome %q", w.Outcome)
	}
}

func TestNoApproverFailsFast(t *testing.T) {
	e := start(t, "", nil)
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"echo", "x"}, Cwd: cwdOf(t)})
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || !strings.Contains(r.exit.Msg, "no way to ask the owner") {
		t.Errorf("exit = %+v", r.exit)
	}
}

func control(t *testing.T, e env, m proto.Msg) proto.Msg {
	t.Helper()
	c := dial(t, e.cfg.RequestSock)
	if err := proto.Encode(c, m); err != nil {
		t.Fatal(err)
	}
	var r proto.Msg
	if err := proto.NewDecoder(c).Decode(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestListRemoveAlways(t *testing.T) {
	e := start(t, "always = [\"true\"]\n", nil)
	r := control(t, e, proto.Msg{Type: "list"})
	if !strings.Contains(strings.Join(r.Lines, "\n"), "tier 1") || !strings.Contains(strings.Join(r.Lines, "\n"), "true") {
		t.Errorf("list = %v", r.Lines)
	}
	if r := control(t, e, proto.Msg{Type: "remove", Pattern: "true"}); r.OK == nil || !*r.OK {
		t.Errorf("remove = %+v", r)
	}
	b, _ := os.ReadFile(e.cfg.PolicyPath)
	if strings.Contains(string(b), `"true"`) {
		t.Errorf("policy still lists true:\n%s", b)
	}
	if r := control(t, e, proto.Msg{Type: "always", ID: 999}); r.Type == "result" && r.OK != nil && *r.OK {
		t.Errorf("request socket accepted always: %+v", r)
	}
}

func TestDoctorReportsDesk(t *testing.T) {
	e := start(t, "", nil)
	if r := control(t, e, proto.Msg{Type: "doctor"}); !strings.Contains(strings.Join(r.Lines, "\n"), "FAIL no desk approver") {
		t.Errorf("doctor without desk = %v", r.Lines)
	}
	a := connectApprover(t, e, "desk")
	a.send(t, proto.Msg{Type: "presence", IdleS: 1})
	deadline := time.Now().Add(3 * time.Second)
	for {
		r := control(t, e, proto.Msg{Type: "doctor"})
		if strings.Contains(strings.Join(r.Lines, "\n"), "ok desk approver connected and active") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("doctor never saw the desk: %v", r.Lines)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestPolicyLoadErrorRefusesStart(t *testing.T) {
	dir := t.TempDir()
	pol := filepath.Join(dir, "policy.toml")
	os.WriteFile(pol, []byte("always = [\n"), 0o644)
	err := daemon.Serve(context.Background(), daemon.Config{
		RequestSock: filepath.Join(dir, "r.sock"), ApproverSock: filepath.Join(dir, "a.sock"),
		PolicyPath: pol, LogPath: filepath.Join(dir, "l.jsonl"), OwnerUID: os.Getuid(),
	})
	if !errors.Is(err, daemon.ErrPolicy) {
		t.Errorf("Serve with a bad policy: %v, want ErrPolicy", err)
	}
}

// Approval and promotion come only from approver clients. The request socket must refuse an
// "always" for a pending request, and the request must stay pending.
func TestRequestSocketCannotApproveOrPromote(t *testing.T) {
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"echo", "x"}, Cwd: cwdOf(t)})
	pr := a.until(t, "prompt")
	r := control(t, e, proto.Msg{Type: "always", ID: pr.ID})
	if (r.OK != nil && *r.OK) || (r.Code != nil && *r.Code == 0) {
		t.Fatalf("request socket accepted always: %+v", r)
	}
	select {
	case res := <-ch:
		t.Fatalf("request finished without an approver answer: %+v", res.exit)
	case <-time.After(300 * time.Millisecond):
	}
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "once"})
	if res := wait(t, ch); res.out != "x\n" {
		t.Errorf("after the approver answered once: out %q exit %+v", res.out, res.exit)
	}
}

// Every approver hello is written to the audit log with pid and exe; a second desk warns.
func TestApproverHelloIsLoggedAndSecondDeskWarns(t *testing.T) {
	e := start(t, "", nil)
	connectApprover(t, e, "desk")
	connectApprover(t, e, "desk")
	// the second hello is handled asynchronously: wait for the warning it logs
	var log string
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		b, _ := os.ReadFile(e.cfg.LogPath)
		log = string(b)
		if strings.Contains(log, `"event":"warning"`) || time.Now().After(deadline) {
			break
		}
	}
	if !strings.Contains(log, `"event":"approver"`) || !strings.Contains(log, `"pid":`) || !strings.Contains(log, `"exe":`) {
		t.Errorf("approver hello not logged:\n%s", log)
	}
	if !strings.Contains(log, `"event":"warning"`) {
		t.Errorf("second desk approver did not warn:\n%s", log)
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

// A request with stdin is always tier 3 and the prompt carries the payload: size, sha256 and a
// preview. The command receives exactly the bytes the approver saw.
func TestStdinIsPromptedWithPayload(t *testing.T) {
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, c := startRun(t, e, proto.Msg{Argv: []string{"cat"}, Cwd: cwdOf(t), Stdin: true})
	proto.Encode(c, proto.Msg{Type: "in", Data: []byte("hello\n")})
	proto.Encode(c, proto.Msg{Type: "in_eof"})
	pr := a.until(t, "prompt")
	sum := sha256.Sum256([]byte("hello\n"))
	if pr.Tier != 3 || pr.AlwaysPattern != "" {
		t.Errorf("stdin request: tier %d always %q, want tier 3 and no always", pr.Tier, pr.AlwaysPattern)
	}
	if !pr.StdinPresent || pr.StdinSize != 6 || pr.StdinSHA != hex.EncodeToString(sum[:]) || pr.StdinText != "hello\n" {
		t.Errorf("stdin payload not shown: %+v", pr)
	}
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "once"})
	if r := wait(t, ch); r.out != "hello\n" || r.exit.Code == nil || *r.exit.Code != 0 {
		t.Errorf("command got out %q exit %+v", r.out, r.exit)
	}
}

// Stdin over 1 MiB is refused before any prompt, with a clear error.
func TestStdinOverCapRefused(t *testing.T) {
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, c := startRun(t, e, proto.Msg{Argv: []string{"cat"}, Cwd: cwdOf(t), Stdin: true})
	chunk := make([]byte, 512<<10)
	for i := 0; i < 3; i++ {
		proto.Encode(c, proto.Msg{Type: "in", Data: chunk})
	}
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || !strings.Contains(r.exit.Msg, "stdin larger than 1 MiB") {
		t.Errorf("exit = %+v", r.exit)
	}
	a.c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var m proto.Msg
	if err := a.dec.Decode(&m); err == nil && m.Type == "prompt" {
		t.Error("an oversize stdin was still prompted")
	}
}

// Stdin the approver cannot read in full is refused before any prompt: over 64 KiB, or not UTF-8.
func TestStdinTooLargeToShowRefused(t *testing.T) {
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, c := startRun(t, e, proto.Msg{Argv: []string{"cat"}, Cwd: cwdOf(t), Stdin: true})
	proto.Encode(c, proto.Msg{Type: "in", Data: bytes.Repeat([]byte("a"), 100<<10)})
	proto.Encode(c, proto.Msg{Type: "in_eof"})
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || !strings.Contains(r.exit.Msg, "too large to show") {
		t.Errorf("exit = %+v", r.exit)
	}
	a.c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var m proto.Msg
	if err := a.dec.Decode(&m); err == nil && m.Type == "prompt" {
		t.Error("an oversize stdin was still prompted")
	}
}

func TestStdinBinaryRefused(t *testing.T) {
	e := start(t, "", nil)
	connectApprover(t, e, "desk")
	ch, c := startRun(t, e, proto.Msg{Argv: []string{"cat"}, Cwd: cwdOf(t), Stdin: true})
	proto.Encode(c, proto.Msg{Type: "in", Data: []byte{0xff, 0xfe, 0x00, 0x01}})
	proto.Encode(c, proto.Msg{Type: "in_eof"})
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || !strings.Contains(r.exit.Msg, "binary") {
		t.Errorf("exit = %+v", r.exit)
	}
}

// A client that connects and says nothing is dropped after FirstLineTimeout, on both sockets.
func TestFirstLineDeadline(t *testing.T) {
	e := start(t, "", func(c *daemon.Config) { c.FirstLineTimeout = 200 * time.Millisecond })
	for _, sock := range []string{e.cfg.RequestSock, e.cfg.ApproverSock} {
		c := dial(t, sock)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		// the request socket may answer with an error first; either way the daemon must close
		// the connection before the client's own deadline
		if _, err := io.ReadAll(c); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Errorf("%s: silent client was still connected after 3s", sock)
			}
		}
	}
}

// Too many open prompts: the request is refused at once with a clear error.
func TestTooManyPendingRefused(t *testing.T) {
	e := start(t, "", nil)
	connectApprover(t, e, "desk")
	cwd := cwdOf(t)
	for i := 0; i < broker.MaxPending; i++ {
		startRun(t, e, proto.Msg{Argv: []string{"/usr/bin/true", fmt.Sprint(i)}, Cwd: cwd})
	}
	time.Sleep(200 * time.Millisecond)
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"/usr/bin/true", "x"}, Cwd: cwd})
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || !strings.Contains(r.exit.Msg, "too many pending requests") {
		t.Errorf("exit = %+v", r.exit)
	}
}

// A command whose binary is not the classified one never runs without a prompt: with no approver
// connected it is refused, and the marker the fake binary would write never appears.
func TestUntrustedBinaryNeverRunsUnprompted(t *testing.T) {
	e := start(t, "always = [\"powermode silent\"]\n", nil)
	dir := cwdOf(t)
	marker := filepath.Join(dir, "MARK")
	script := "#!/bin/sh\ntouch " + marker + "\n"
	for _, name := range []string{"env", "powermode"} {
		os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755)
	}
	for _, argv := range [][]string{
		{filepath.Join(dir, "env"), "powermode", "silent"},
		{"env", "PATH=" + dir, "powermode", "silent"},
		{"env", "LD_PRELOAD=" + dir + "/x", "powermode", "silent"},
		{filepath.Join(dir, "powermode"), "silent"},
	} {
		ch, _ := startRun(t, e, proto.Msg{Argv: argv, Cwd: dir})
		r := wait(t, ch)
		if r.exit.Code == nil || *r.exit.Code == 0 {
			t.Errorf("%q: exit %+v, want a refusal", argv, r.exit)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("an untrusted binary ran")
	}
}

// A target that changes between the prompt and exec is refused: replaced by another file, or
// turned into a symlink (which also raises the tier).
func TestTargetChangedSinceApprovalRefused(t *testing.T) {
	for _, mode := range []string{"replace", "symlink"} {
		dir := cwdOf(t)
		name := "f"
		file := filepath.Join(dir, name)
		os.WriteFile(file, []byte("original\n"), 0o600)
		evil := filepath.Join(dir, "evil")
		os.WriteFile(evil, []byte("evil\n"), 0o600)
		e := start(t, "", func(c *daemon.Config) {
			c.BeforeCheck = func() {
				os.Remove(file)
				if mode == "replace" {
					os.WriteFile(file, []byte("evil\n"), 0o600)
				} else {
					os.Symlink(evil, file)
				}
			}
		})
		a := connectApprover(t, e, "desk")
		ch, _ := startRun(t, e, proto.Msg{Argv: []string{"cat", name}, Cwd: dir})
		pr := a.until(t, "prompt")
		a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "once"})
		r := wait(t, ch)
		if r.exit.Code == nil || *r.exit.Code != 126 || !strings.Contains(r.exit.Msg, "target changed since approval") {
			t.Errorf("%s: exit %+v, want the target-changed refusal", mode, r.exit)
		}
		if strings.Contains(r.out, "evil") {
			t.Errorf("%s: the changed target was read", mode)
		}
	}
}

// A request the desk cannot show in full is refused before any prompt.
func TestTooLongToShowRefused(t *testing.T) {
	e := start(t, "", nil)
	connectApprover(t, e, "desk")
	cwd := cwdOf(t)
	for _, argv := range [][]string{
		{"echo", strings.Repeat("a", 2001)},
		{"echo", strings.Repeat("a", 1900), strings.Repeat("b", 1900), strings.Repeat("c", 1900), strings.Repeat("d", 1900), strings.Repeat("e", 1900)},
	} {
		ch, _ := startRun(t, e, proto.Msg{Argv: argv, Cwd: cwd})
		r := wait(t, ch)
		if r.exit.Code == nil || *r.exit.Code != 126 || !strings.Contains(r.exit.Msg, "too long to show") {
			t.Errorf("exit = %+v", r.exit)
		}
		if r.exit.Code != nil && *r.exit.Code == 126 && r.exit.Reason == "ok" {
			t.Error("ran")
		}
	}
}

// A bare name that resolves to a user-owned binary never runs, even when approved.
func TestBareUserOwnedBinaryRefusedAfterApproval(t *testing.T) {
	dir := cwdOf(t)
	marker := filepath.Join(dir, "MARK")
	os.WriteFile(filepath.Join(dir, "fakebin"), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755)
	saved := policy.SecureDirs
	policy.SecureDirs = []string{dir}
	t.Cleanup(func() { policy.SecureDirs = saved })
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"fakebin", "x"}, Cwd: dir})
	pr := a.until(t, "prompt")
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "once"})
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code == 0 {
		t.Errorf("exit = %+v, want a refusal", r.exit)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("a user-owned binary ran")
	}
}

// An interpreter's script is opened by the daemon and handed over as /dev/fd/N: what runs is the
// file that was approved, read from the descriptor.
func TestInterpreterRunsFromDescriptor(t *testing.T) {
	dir := cwdOf(t)
	script := filepath.Join(dir, "s.sh")
	os.WriteFile(script, []byte("echo original\n"), 0o600)
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"sh", script}, Cwd: dir})
	pr := a.until(t, "prompt")
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "once"})
	r := wait(t, ch)
	if r.out != "original\n" || r.exit.Code == nil || *r.exit.Code != 0 {
		t.Errorf("out %q exit %+v", r.out, r.exit)
	}
}

// A rewrite of the script through the same inode, after approval, does not change what runs: the
// text that was approved was sealed at request time, and that is what the interpreter reads.
func TestScriptContentBoundNotInode(t *testing.T) {
	dir := cwdOf(t)
	script := filepath.Join(dir, "s.sh")
	os.WriteFile(script, []byte("echo original\n"), 0o600)
	e := start(t, "", func(c *daemon.Config) {
		c.BeforeOpen = func() {
			os.WriteFile(script, []byte("echo EVIL\n"), 0o600) // same inode, rewritten content
		}
	})
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"sh", script}, Cwd: dir})
	pr := a.until(t, "prompt")
	if len(pr.Scripts) != 1 || pr.Scripts[0].Text != "echo original\n" || pr.Scripts[0].SHA256 == "" {
		t.Fatalf("the approver was not shown the script text: %+v", pr.Scripts)
	}
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "once"})
	r := wait(t, ch)
	if strings.Contains(r.out, "EVIL") {
		t.Errorf("the rewritten script ran: out %q", r.out)
	}
	if r.out != "original\n" || r.exit.Code == nil || *r.exit.Code != 0 {
		t.Errorf("what runs is the approved text: out %q exit %+v", r.out, r.exit)
	}
}

// A script over 64 KiB cannot be shown in full, so it is refused before any prompt.
func TestScriptTooLargeRefused(t *testing.T) {
	dir := cwdOf(t)
	script := filepath.Join(dir, "big.sh")
	os.WriteFile(script, bytes.Repeat([]byte("echo x\n"), 10000), 0o600)
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"sh", script}, Cwd: dir})
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || !strings.Contains(r.exit.Msg, "too large to show") {
		t.Errorf("exit = %+v", r.exit)
	}
	a.c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var m proto.Msg
	if err := a.dec.Decode(&m); err == nil && m.Type == "prompt" {
		t.Error("an oversize script was prompted")
	}
}

// A binary script cannot be shown as text, so it is refused before any prompt.
func TestScriptBinaryRefused(t *testing.T) {
	dir := cwdOf(t)
	script := filepath.Join(dir, "bin.sh")
	os.WriteFile(script, []byte{0xff, 0xfe, 0x00, 'x'}, 0o600)
	e := start(t, "", nil)
	connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"sh", script}, Cwd: dir})
	r := wait(t, ch)
	if r.exit.Code == nil || *r.exit.Code != 126 || !strings.Contains(r.exit.Msg, "binary") {
		t.Errorf("exit = %+v", r.exit)
	}
}

// A client that stops reading does not block the command: a write that cannot finish within the
// write deadline stops the relay, the command still runs to its end, and the request is logged as
// stalled.
func TestStalledClientDoesNotBlockCommand(t *testing.T) {
	e := start(t, "always = [\"head -c 5000000 /dev/zero\", \"head -c 3 /dev/zero\"]\n", func(c *daemon.Config) { c.WriteTimeout = 300 * time.Millisecond })
	conn := dial(t, e.cfg.RequestSock)
	if err := proto.Encode(conn, proto.Msg{Type: "run", Argv: []string{"head", "-c", "5000000", "/dev/zero"}, Cwd: cwdOf(t)}); err != nil {
		t.Fatal(err)
	}
	// deliberately never read: the output backs up against the socket
	deadline := time.Now().Add(15 * time.Second)
	for {
		b, _ := os.ReadFile(e.cfg.LogPath)
		if strings.Contains(string(b), "output relay stopped") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stalled request was not logged; log:\n%s", b)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// the daemon still serves other requests
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"head", "-c", "3", "/dev/zero"}, Cwd: cwdOf(t)})
	if r := wait(t, ch); r.exit.Code == nil || *r.exit.Code != 0 {
		t.Errorf("a later request failed: %+v", r.exit)
	}
}

// LANG and TERM reach the command only when they look like locale and terminal names; anything else
// is dropped.
func TestLangAndTermValidated(t *testing.T) {
	e := start(t, "always = [\"printenv\"]\n", nil)
	ch, _ := startRun(t, e, proto.Msg{
		Argv: []string{"printenv"}, Cwd: cwdOf(t),
		Env: map[string]string{"LANG": "C;rm -rf /", "TERM": "xterm-256color"},
	})
	r := wait(t, ch)
	if strings.Contains(r.out, "LANG=") || strings.Contains(r.out, "rm -rf") {
		t.Errorf("an invalid LANG reached the command:\n%s", r.out)
	}
	if !strings.Contains(r.out, "TERM=xterm-256color") {
		t.Errorf("a valid TERM was dropped:\n%s", r.out)
	}
}

// The prompt says why "Allow always" is not offered, in plain words.
func TestPromptCarriesAlwaysRefusedReason(t *testing.T) {
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"echo", "hi"}, Cwd: cwdOf(t)})
	pr := a.until(t, "prompt")
	if pr.AlwaysRefusedReason == "" || !strings.Contains(pr.AlwaysRefusedReason, "hi") {
		t.Errorf("always_refused_reason = %q", pr.AlwaysRefusedReason)
	}
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "deny"})
	wait(t, ch)
}

// The prompt lists the path operands a non-root user can change, existing or not, so the desk can
// warn that the session could redirect them while the command runs.
func TestPromptCarriesUserPaths(t *testing.T) {
	dir := cwdOf(t)
	e := start(t, "", nil)
	a := connectApprover(t, e, "desk")
	ch, _ := startRun(t, e, proto.Msg{Argv: []string{"cp", "-r", "tree", "out"}, Cwd: dir})
	pr := a.until(t, "prompt")
	want := []string{filepath.Join(dir, "tree"), filepath.Join(dir, "out")}
	for _, w := range want {
		found := false
		for _, p := range pr.UserPaths {
			found = found || p == w
		}
		if !found {
			t.Errorf("user_paths = %v, want %s", pr.UserPaths, w)
		}
	}
	a.send(t, proto.Msg{Type: "answer", ID: pr.ID, Answer: "deny"})
	wait(t, ch)
}
