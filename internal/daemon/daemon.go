// Package daemon is rootgated: it accepts CLI requests and approver clients on two unix sockets,
// classifies requests by policy, asks approvers, runs approved commands and logs every request.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"syscall"
	"time"

	"rootgate/internal/audit"
	"rootgate/internal/broker"
	"rootgate/internal/peer"
	"rootgate/internal/policy"
	"rootgate/internal/proto"
)

// Config holds the paths and identities. Tests set temp paths; production uses the defaults in cmd/rootgated.
type Config struct {
	RequestSock  string
	ApproverSock string
	PolicyPath   string
	LogPath      string
	OwnerUID     int
	OwnerHome    string        // "~" in path patterns; looked up from OwnerUID when empty
	Deadline     time.Duration // per request; 8 min when zero
	// FirstLineTimeout bounds how long a new connection may take to send its first line (the request,
	// or the approver's hello). 10 s when zero.
	FirstLineTimeout time.Duration
	// BeforeCheck is a test seam: it runs after approval and before the re-check that precedes exec,
	// so tests can change a target while the prompt is open.
	BeforeCheck func()
	// BeforeOpen is a test seam: it runs after the re-check and before the script descriptors open.
	BeforeOpen func()
	// WriteTimeout bounds each write to a client. A client that stops reading gets its relay stopped
	// (the command still runs, its output discarded). 30 s when zero.
	WriteTimeout time.Duration
	RunAs        *syscall.Credential // nil: commands run as the daemon's own identity
}

// ErrPolicy wraps a policy file error at start (the daemon refuses to start).
var ErrPolicy = errors.New("policy")

const (
	DefaultDeadline     = 8 * time.Minute
	DefaultFirstLine    = 10 * time.Second
	DefaultWriteTimeout = 30 * time.Second
	deskWindow          = 30 * time.Second
	deskFallback        = 60 * time.Second
	securePath          = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// Daemon is the running state.
type Daemon struct {
	cfg  Config
	home string
	brk  *broker.Broker
	log  *audit.Logger

	polMu sync.RWMutex
	pol   *policy.Policy

	nextID int64

	deskMu sync.Mutex
	desks  int // approver clients with channel "desk" connected now
}

// Serve runs the daemon until ctx is done. It returns an ErrPolicy error if the policy does not load.
func Serve(ctx context.Context, cfg Config) error {
	if cfg.Deadline <= 0 {
		cfg.Deadline = DefaultDeadline
	}
	if cfg.FirstLineTimeout <= 0 {
		cfg.FirstLineTimeout = DefaultFirstLine
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	pol, err := policy.Load(cfg.PolicyPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	if cfg.OwnerHome == "" {
		if u, err := user.LookupId(strconv.Itoa(cfg.OwnerUID)); err == nil {
			cfg.OwnerHome = u.HomeDir
		}
	}
	d := &Daemon{
		cfg:  cfg,
		home: cfg.OwnerHome,
		brk:  broker.New(broker.RealClock{}, deskWindow, deskFallback, cfg.Deadline),
		log:  &audit.Logger{Path: cfg.LogPath},
		pol:  pol,
	}
	reqLn, err := listen(cfg.RequestSock)
	if err != nil {
		return err
	}
	apprLn, err := listen(cfg.ApproverSock)
	if err != nil {
		reqLn.Close()
		return err
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-hup:
				if err := d.reload(); err != nil {
					fmt.Fprintln(os.Stderr, "rootgated: reload kept the old policy:", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	go accept(reqLn, d.handleRequest)
	go accept(apprLn, d.handleApprover)
	<-ctx.Done()
	reqLn.Close()
	apprLn.Close()
	return nil
}

func listen(path string) (*net.UnixListener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	os.Remove(path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func accept(ln *net.UnixListener, handle func(*net.UnixConn)) {
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		go func(c *net.UnixConn) {
			defer func() {
				if r := recover(); r != nil {
					fmt.Fprintf(os.Stderr, "rootgated: panic in connection handler: %v\n%s", r, debug.Stack())
					c.Close()
				}
			}()
			handle(c)
		}(c)
	}
}

// serve runs fn for one request. A panic is logged and answered with an error, so one bad request
// cannot take the daemon down.
func (d *Daemon) serve(w *writer, what string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "rootgated: panic serving %s: %v\n%s", what, r, debug.Stack())
			w.send(exitMsg(126, "error", "internal error"))
		}
	}()
	fn()
}

func (d *Daemon) policy() *policy.Policy {
	d.polMu.RLock()
	defer d.polMu.RUnlock()
	return d.pol
}

// reload re-reads the policy file. On error the current policy stays.
func (d *Daemon) reload() error {
	pol, err := policy.Load(d.cfg.PolicyPath)
	if err != nil {
		return err
	}
	d.polMu.Lock()
	d.pol = pol
	d.polMu.Unlock()
	return nil
}

// writer serialises messages onto one connection. A write that does not finish within timeout
// means the client has stopped reading: the relay stops for good, and the command keeps running with
// its output discarded, so it is never blocked by its own pipe.
type writer struct {
	mu      sync.Mutex
	c       net.Conn
	timeout time.Duration
	stalled bool
}

func (w *writer) send(m proto.Msg) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stalled {
		return
	}
	if w.timeout > 0 {
		w.c.SetWriteDeadline(time.Now().Add(w.timeout))
	}
	err := proto.Encode(w.c, m)
	if err == nil {
		return
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		w.stalled = true
		fmt.Fprintln(os.Stderr, "rootgated: a client stopped reading; its output relay is stopped")
	}
	// any other error: the client is gone, and its reader will notice
}

func exitMsg(code int, reason, msg string) proto.Msg {
	return proto.Msg{Type: "exit", Code: &code, Reason: reason, Msg: msg}
}

func result(ok bool, errText string, lines []string) proto.Msg {
	return proto.Msg{Type: "result", OK: &ok, Error: errText, Lines: lines}
}

func (d *Daemon) handleRequest(c *net.UnixConn) {
	defer c.Close()
	w := &writer{c: c, timeout: d.cfg.WriteTimeout}
	pid, uid, err := peer.Cred(c)
	if err != nil || uid != d.cfg.OwnerUID {
		w.send(exitMsg(126, "error", "not allowed"))
		return
	}
	dec := proto.NewDecoder(c)
	var m proto.Msg
	c.SetReadDeadline(time.Now().Add(d.cfg.FirstLineTimeout))
	if err := dec.Decode(&m); err != nil {
		w.send(exitMsg(126, "error", "bad request"))
		return
	}
	c.SetReadDeadline(time.Time{})
	d.serve(w, "request", func() {
		switch m.Type {
		case "run":
			d.run(c, dec, w, pid, m)
		case "list", "log", "remove", "reload", "doctor":
			w.send(d.control(m))
		default:
			w.send(exitMsg(126, "error", "unknown request type"))
		}
	})
}

// handleApprover serves one approver client. ACCEPTED LIMIT (see Limits in the README): any
// process running as the owner can connect here as "desk" and approve its own request. The owner
// chose taps and clicks over codes; on X11 the same uid can click the dialog anyway. This is not
// a bug to fix in the daemon. What we do is make it visible: every hello is written to the audit
// log with pid, exe and cmdline, and a second desk approver logs a warning.
func (d *Daemon) handleApprover(c *net.UnixConn) {
	defer c.Close()
	pid, uid, err := peer.Cred(c)
	if err != nil || uid != d.cfg.OwnerUID {
		return
	}
	dec := proto.NewDecoder(c)
	var h proto.Msg
	c.SetReadDeadline(time.Now().Add(d.cfg.FirstLineTimeout))
	if err := dec.Decode(&h); err != nil || h.Type != "hello" || h.Channel == "" {
		return
	}
	c.SetReadDeadline(time.Time{})
	d.auditApproverHello(pid, h.Channel)
	if h.Channel == "desk" {
		d.deskMu.Lock()
		d.desks++
		n := d.desks
		d.deskMu.Unlock()
		defer func() {
			d.deskMu.Lock()
			d.desks--
			d.deskMu.Unlock()
		}()
		if n > 1 {
			d.auditEvent(audit.Entry{Event: "warning", Channel: "desk", Note: "more than one desk approver connected"})
		}
	}
	out := make(chan proto.Msg, 64)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case m := <-out:
				if proto.Encode(c, m) != nil {
					return
				}
			case <-done:
				return
			}
		}
	}()
	send := func(v any) error {
		select {
		case out <- v.(proto.Msg):
			return nil
		default:
			return errors.New("approver is not keeping up")
		}
	}
	id, remove := d.brk.AddApprover(h.Channel, send)
	defer remove()
	for {
		var m proto.Msg
		if err := dec.Decode(&m); err != nil {
			return
		}
		switch m.Type {
		case "presence":
			d.brk.Presence(id, time.Duration(m.IdleS)*time.Second, m.Locked)
		case "answer":
			ok := true
			ack := proto.Msg{Type: "ack", ID: m.ID}
			if err := d.brk.Answer(id, m.ID, m.Answer); err != nil {
				ok = false
				ack.Error = err.Error()
			}
			ack.OK = &ok
			_ = send(ack)
		}
	}
}

// auditApproverHello records who connected as an approver.
func (d *Daemon) auditApproverHello(pid int, channel string) {
	exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	cmdline := ""
	if chain := peer.Chain(pid, 1); len(chain) == 1 {
		cmdline = chain[0].Cmdline
	}
	d.auditEvent(audit.Entry{Event: "approver", Channel: channel, Pid: pid, Exe: exe, Cmdline: cmdline})
}

func (d *Daemon) auditEvent(e audit.Entry) {
	e.Time = time.Now()
	e.UID = d.cfg.OwnerUID
	if err := d.log.Write(e); err != nil {
		fmt.Fprintln(os.Stderr, "rootgated: cannot write the audit log:", err)
	}
}

// promote adds raw to the always list of the policy file and reloads.
func (d *Daemon) promote(raw, channel string) error {
	pat, err := policy.ParsePattern(raw)
	if err != nil {
		return err
	}
	comment := fmt.Sprintf("promoted %s via %s", time.Now().Format("2006-01-02"), channel)
	if err := policy.AppendAlways(d.cfg.PolicyPath, pat, comment); err != nil {
		return err
	}
	return d.reload()
}
