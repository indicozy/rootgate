// Package peer finds out who is on the other end of a unix socket and what process tree they are in.
package peer

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Cred returns the pid and uid of the peer of a unix socket (SO_PEERCRED).
func Cred(conn *net.UnixConn) (pid, uid int, err error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if cerr != nil {
		return 0, 0, cerr
	}
	return int(cred.Pid), int(cred.Uid), nil
}

// Proc is one process in an ancestry chain.
type Proc struct {
	Pid     int
	PPid    int
	Comm    string
	Cmdline string
	Cwd     string
}

// Chain returns pid and up to max-1 of its ancestors, read from /proc. It stops at init.
func Chain(pid, max int) []Proc {
	var out []Proc
	for pid > 1 && len(out) < max {
		p, ok := readProc(pid)
		if !ok {
			break
		}
		out = append(out, p)
		pid = p.PPid
	}
	return out
}

func readProc(pid int) (Proc, bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return Proc{}, false
	}
	// comm is in parens and may contain spaces; ppid is the second field after the last ')'
	s := string(stat)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return Proc{}, false
	}
	fields := strings.Fields(s[i+1:])
	if len(fields) < 2 {
		return Proc{}, false
	}
	ppid, _ := strconv.Atoi(fields[1])
	p := Proc{Pid: pid, PPid: ppid}
	if b, err := os.ReadFile(dir + "/comm"); err == nil {
		p.Comm = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(dir + "/cmdline"); err == nil {
		p.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
	}
	if c, err := os.Readlink(dir + "/cwd"); err == nil {
		p.Cwd = c
	}
	return p, true
}

// Asker names the session a request came from: the folder of the asking process (chain[0]),
// prefixed with "tmux:" when a tmux server is in the chain, and suffixed with " / claude" when a
// claude process is in the chain. The tmux session name itself is not resolved (folder only).
func Asker(chain []Proc) string {
	if len(chain) == 0 {
		return ""
	}
	label := ""
	if cwd := chain[0].Cwd; cwd != "" {
		label = filepath.Base(cwd)
	}
	if label == "" || label == "/" || label == "." {
		label = chain[0].Comm
	}
	claude, tmux := false, false
	for _, p := range chain {
		if p.Comm == "claude" {
			claude = true
		}
		if strings.HasPrefix(p.Comm, "tmux") {
			tmux = true
		}
	}
	s := label
	if tmux {
		s = "tmux:" + s
	}
	if claude {
		s += " / claude"
	}
	return s
}
