package peer

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestCredOverUnixSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			c.Read(buf)
		}
	}()
	conn, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pid, uid, err := Cred(conn)
	if err != nil {
		t.Fatal(err)
	}
	if uid != os.Getuid() {
		t.Errorf("uid = %d, want %d", uid, os.Getuid())
	}
	if pid != os.Getpid() {
		t.Errorf("pid = %d, want %d", pid, os.Getpid())
	}
}

func TestChainSelf(t *testing.T) {
	chain := Chain(os.Getpid(), 5)
	if len(chain) == 0 || len(chain) > 5 {
		t.Fatalf("chain length %d", len(chain))
	}
	if chain[0].Pid != os.Getpid() {
		t.Errorf("first element pid %d, want self", chain[0].Pid)
	}
	if chain[0].Comm == "" {
		t.Error("comm of self is empty")
	}
	if chain[0].Cwd == "" {
		t.Error("cwd of self is empty")
	}
}

func TestAsker(t *testing.T) {
	tests := []struct {
		name  string
		chain []Proc
		want  string
	}{
		{"claude in shell", []Proc{{Comm: "claude", Cwd: "/home/x/myproject"}, {Comm: "zsh"}}, "myproject / claude"},
		{"plain shell", []Proc{{Comm: "zsh", Cwd: "/home/x/myproject"}}, "myproject"},
		{"claude in tmux", []Proc{{Comm: "claude", Cwd: "/home/x/myproject"}, {Comm: "zsh"}, {Comm: "tmux: server"}}, "tmux:myproject / claude"},
		{"no cwd falls back to comm", []Proc{{Comm: "claude"}}, "claude / claude"},
	}
	for _, tc := range tests {
		if got := Asker(tc.chain); got != tc.want {
			t.Errorf("%s: Asker = %q, want %q", tc.name, got, tc.want)
		}
	}
}
