package daemon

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
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"rootgate/internal/audit"
	"rootgate/internal/broker"
	"rootgate/internal/peer"
	"rootgate/internal/policy"
	"rootgate/internal/proto"
)

// run handles one "run" request: classify, ask if needed, execute, log.
func (d *Daemon) run(c net.Conn, dec *proto.Decoder, w *writer, pid int, m proto.Msg) {
	start := time.Now()
	id := int(atomic.AddInt64(&d.nextID, 1))
	chain := peer.Chain(pid, 5)
	e := audit.Entry{Time: start, ID: id, UID: d.cfg.OwnerUID, Chain: chainStrings(chain), Argv: m.Argv, Cwd: m.Cwd}

	if len(m.Argv) == 0 {
		e.Reason = "empty command"
		d.end(w, &e, start, exitMsg(126, "error", "empty command"))
		return
	}
	if err := checkCwd(m.Cwd); err != nil {
		e.Reason = "bad cwd"
		d.end(w, &e, start, exitMsg(126, "error", err.Error()))
		return
	}
	tier, _ := d.policy().ClassifyIn(m.Argv, d.home, m.Cwd)
	if tier == policy.TierDeny {
		e.Tier = int(tier)
		e.Reason = "denied by policy"
		d.end(w, &e, start, exitMsg(126, "denied", "refused by policy"))
		return
	}
	if m.Stdin {
		tier = policy.TierAlwaysAsk // a payload the approver cannot be sure of: never always
	}
	if tooLongToShow(m.Argv) {
		e.Reason = "too long to show"
		d.end(w, &e, start, exitMsg(126, "error", "too long to show; put it in a root-owned file"))
		return
	}
	e.Tier = int(tier)

	// The whole stdin is read before anything is prompted, so the approver sees what runs.
	var stdin []byte
	var sinfo *broker.Stdin
	if m.Stdin {
		data, err := d.readStdin(c, dec)
		if err != nil {
			e.Reason = err.Error()
			d.end(w, &e, start, exitMsg(126, "error", err.Error()))
			return
		}
		if len(data) > stdinShowMax {
			e.Reason = errStdinTooBig.Error()
			d.end(w, &e, start, exitMsg(126, "error", errStdinTooBig.Error()))
			return
		}
		if !utf8.Valid(data) {
			e.Reason = errStdinBinary.Error()
			d.end(w, &e, start, exitMsg(126, "error", errStdinBinary.Error()))
			return
		}
		stdin = data
		sum := sha256.Sum256(data)
		sinfo = &broker.Stdin{Size: len(data), SHA256: hex.EncodeToString(sum[:]), Text: string(data)}
	}

	var ctx context.Context
	var cancel context.CancelFunc
	if m.Timeout > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), time.Duration(m.Timeout)*time.Second)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	defer cancel()

	go d.watch(dec, cancel)

	// what the approval is about: the tier and what every path argument names now
	scripts, err := prepareScripts(m.Argv, m.Cwd)
	if err != nil {
		e.Reason = err.Error()
		d.end(w, &e, start, exitMsg(126, "error", err.Error()))
		return
	}
	defer releaseScripts(scripts)
	snap := policy.Snapshot(m.Argv, m.Cwd)
	note := ""
	if tier != policy.TierAlways {
		raw := ""
		if tier == policy.TierAsk {
			if g, err := policy.GeneralizeIn(m.Argv, d.home, m.Cwd); err == nil {
				raw = g.Raw
			}
		}
		reason := ""
		switch {
		case m.Stdin:
			reason = "a command with stdin always asks"
		case raw != "":
		case tier == policy.TierAlwaysAsk:
			reason = "this kind of command always asks"
		default:
			reason = policy.AlwaysRefusal(m.Argv, d.home, m.Cwd)
		}
		w.send(proto.Msg{Type: "waiting", ID: id, Tier: int(tier)})
		ans, ch, err := d.brk.Ask(ctx, broker.Prompt{
			AlwaysRefusedReason: reason,
			ID:                  id, Tier: int(tier), Argv: m.Argv, Cwd: m.Cwd, Asker: peer.Asker(chain), AlwaysPattern: raw,
			Stdin: sinfo, Scripts: scriptInfos(scripts), UserPaths: policy.UserPaths(m.Argv, m.Cwd),
		})
		if err != nil {
			switch {
			case errors.Is(err, broker.ErrTooManyPending):
				e.Reason = "too many pending"
				d.end(w, &e, start, exitMsg(126, "error", "too many pending requests: answer the open prompts first"))
			case errors.Is(err, broker.ErrNoApprover):
				e.Reason = "no approver"
				d.end(w, &e, start, exitMsg(126, "error", "no way to ask the owner right now (no desk dialog running)"))
			case errors.Is(err, broker.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
				e.Reason = "timeout"
				d.end(w, &e, start, exitMsg(126, "timeout", "no answer"))
			default:
				e.Reason = "cancelled by client"
				d.end(w, &e, start, proto.Msg{})
			}
			return
		}
		e.Answer, e.Channel = ans, ch
		if ans == "deny" {
			e.Reason = "denied"
			d.end(w, &e, start, exitMsg(126, "denied", "denied by owner"))
			return
		}
		if ans == "always" {
			if err := d.promote(raw, ch); err != nil {
				note = "rootgate: could not save the always rule (" + err.Error() + "); running once\n"
			} else {
				e.Promoted = raw
			}
		}
	}
	if note != "" {
		w.send(proto.Msg{Type: "out", Fd: 2, Data: []byte(note)})
	}
	if d.cfg.BeforeCheck != nil {
		d.cfg.BeforeCheck()
	}
	// re-check right before exec: the tier must not have risen, and no target may have changed
	if now, _ := d.policy().ClassifyIn(m.Argv, d.home, m.Cwd); now > tier || !sameSnapshot(policy.Snapshot(m.Argv, m.Cwd), snap) {
		e.Reason = "target changed since approval"
		d.end(w, &e, start, exitMsg(126, "error", "target changed since approval"))
		return
	}
	if d.cfg.BeforeOpen != nil {
		d.cfg.BeforeOpen()
	}
	argv, extra, opened, err := openScripts(m.Argv, scripts)
	if err != nil {
		e.Reason = "target changed"
		d.end(w, &e, start, exitMsg(126, "error", errTargetChanged.Error()))
		return
	}
	code := d.exec(w, m, stdin, argv, extra)
	for _, f := range opened {
		f.Close()
	}
	e.Exit = &code
	d.end(w, &e, start, proto.Msg{Type: "exit", Code: &code, Reason: "ok"})
}

// end writes the request's audit entry, then sends its final message. Logging first means that
// by the time a client sees its exit, "rootgate log" already shows the request.
// A zero message is logged only (the client has gone).
func (d *Daemon) end(w *writer, e *audit.Entry, start time.Time, m proto.Msg) {
	if w.stalled && e.Note == "" {
		e.Note = "output relay stopped: the client stopped reading"
	}
	e.DurationMS = time.Since(start).Milliseconds()
	if err := d.log.Write(*e); err != nil {
		fmt.Fprintln(os.Stderr, "rootgated: cannot write the request log:", err)
	}
	if m.Type != "" {
		w.send(m)
	}
}

// validEnvValue: the only LANG and TERM values passed on. Anything else is dropped, not passed.
var validEnvValue = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)

// tooLongToShow: the desk cannot show an argument over 2000 characters, or a command over 8000.
// Such a command is refused rather than shown in part.
func tooLongToShow(argv []string) bool {
	total := 0
	for _, a := range argv {
		n := utf8.RuneCountInString(a)
		if n > 2000 {
			return true
		}
		total += n + 1
	}
	return total > 8000
}

func sameSnapshot(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// stdinMax is the most stdin a request may carry.
const stdinMax = 1 << 20

// stdinShowMax is the most stdin a prompt can show in full. Larger, or binary, stdin is refused:
// the approver must always see exactly what runs.
const stdinShowMax = 64 << 10

var (
	errStdinTooLarge   = errors.New("stdin larger than 1 MiB refused")
	errStdinIncomplete = errors.New("stdin not finished: the client went away")
	errStdinTooBig     = errors.New("stdin too large to show (over 64 KiB): write it to a file and pass the path")
	errStdinBinary     = errors.New("stdin is binary (not valid UTF-8): write it to a file and pass the path")
)

// readStdin collects the client's stdin up to in_eof. Over stdinMax it refuses; a client that
// goes away mid-stream is an error too.
func (d *Daemon) readStdin(c net.Conn, dec *proto.Decoder) ([]byte, error) {
	c.SetReadDeadline(time.Now().Add(d.cfg.Deadline))
	defer c.SetReadDeadline(time.Time{})
	var buf []byte
	for {
		var x proto.Msg
		if err := dec.Decode(&x); err != nil {
			return nil, errStdinIncomplete
		}
		switch x.Type {
		case "in":
			if len(buf)+len(x.Data) > stdinMax {
				return nil, errStdinTooLarge
			}
			buf = append(buf, x.Data...)
		case "in_eof":
			return buf, nil
		}
	}
}

// watch waits for the client to go away after its request. That cancels the wait for approval;
// a command already running is not stopped.
func (d *Daemon) watch(dec *proto.Decoder, cancel context.CancelFunc) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "rootgated: panic watching a client: %v\n", r)
			cancel()
		}
	}()
	for {
		var x proto.Msg
		if err := dec.Decode(&x); err != nil {
			cancel()
			return
		}
	}
}

// exec runs the command with the fixed environment and cwd, relaying its output. It returns the exit code.
func (d *Daemon) exec(w *writer, m proto.Msg, stdin []byte, argv []string, files []*os.File) int {
	path, err := resolveBinary(m.Argv[0])
	if err != nil {
		w.send(proto.Msg{Type: "out", Fd: 2, Data: []byte("rootgate: " + err.Error() + "\n")})
		return 127
	}
	env := []string{"PATH=" + securePath, "HOME=/root"}
	for _, k := range []string{"LANG", "TERM"} {
		if v := m.Env[k]; validEnvValue.MatchString(v) {
			env = append(env, k+"="+v)
		}
	}
	// argv[0] is the name the caller wrote, the one classification saw: a multi-call binary
	// dispatches on it. Path is the verified file that runs.
	cmd := &exec.Cmd{
		Path:       path,
		Args:       append([]string{m.Argv[0]}, argv[1:]...),
		ExtraFiles: files,
		Dir:        m.Cwd,
		Env:        env,
		Stdout:     &relay{w: w, fd: 1},
		Stderr:     &relay{w: w, fd: 2},
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	if d.cfg.RunAs != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: d.cfg.RunAs}
	}
	if err := cmd.Start(); err != nil {
		w.send(proto.Msg{Type: "out", Fd: 2, Data: []byte("rootgate: cannot start " + m.Argv[0] + ": " + err.Error() + "\n")})
		return 127
	}
	_ = cmd.Wait()
	return exitCode(cmd.ProcessState)
}

// relay forwards command output as "out" messages. It always reports success, so a gone client
// never stops the command from being drained.
type relay struct {
	w  *writer
	fd int
}

func (r *relay) Write(p []byte) (int, error) {
	r.w.send(proto.Msg{Type: "out", Fd: r.fd, Data: append([]byte(nil), p...)})
	return len(p), nil
}

var _ io.Writer = (*relay)(nil)

func exitCode(ps *os.ProcessState) int {
	if ps == nil {
		return 127
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}

// resolve finds a bare command on the fixed secure PATH, as a shell would.
// resolveBinary is the one place the file that runs is chosen: a bare name through the secure PATH,
// a path through its symlinks. The file must be root-owned, with no non-root-writable directory above
// it, whichever way it was named. The exec uses the returned real path.
func resolveBinary(name string) (string, error) {
	var p string
	if strings.Contains(name, "/") {
		real, err := filepath.EvalSymlinks(name)
		if err != nil {
			return "", fmt.Errorf("%s: %v", name, err)
		}
		p = real
	} else {
		p = policy.ResolveBare(name)
		if p == "" {
			return "", fmt.Errorf("%s: command not found", name)
		}
	}
	if !policy.RootOwnedPath(p) {
		return "", fmt.Errorf("%s: not a root-owned binary", name)
	}
	return p, nil
}

func checkCwd(cwd string) error {
	if !filepath.IsAbs(cwd) {
		return errors.New("cwd must be an absolute path")
	}
	st, err := os.Stat(cwd)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errors.New("cwd is not a directory")
	}
	return nil
}

func chainStrings(chain []peer.Proc) []string {
	out := make([]string, 0, len(chain))
	for _, p := range chain {
		out = append(out, strings.TrimSpace(p.Comm+" "+p.Cmdline))
	}
	return out
}
