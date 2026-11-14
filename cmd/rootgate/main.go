// Command rootgate runs one command as root through rootgated, or manages the daemon.
//
//	rootgate [--cwd DIR] [--timeout S] [--stdin] [--] CMD ARGS...
//	rootgate list | log [-n N] | remove PATTERN | reload | doctor
//
// Exit codes: the command's own code; denied or no answer 126; daemon not running 127; usage 2.
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"rootgate/internal/proto"
)

const (
	defaultSocket = "/run/rootgate/request.sock"
	notRunning    = "rootgated is not running (systemctl status rootgated)"
	usage         = "usage: rootgate [--cwd DIR] [--timeout S] [--stdin] [--] CMD ARGS...\n" +
		"       rootgate list | log [-n N] | remove PATTERN | reload | doctor"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func socketPath() string {
	if s := os.Getenv("ROOTGATE_SOCKET"); s != "" {
		return s
	}
	return defaultSocket
}

type runOpts struct {
	cwd     string
	timeout int
	stdin   bool
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	switch args[0] {
	case "list", "log", "remove", "reload", "doctor":
		return subcommand(args, stdout, stderr)
	}
	o, argv, err := parseRun(args)
	if err != nil {
		fmt.Fprintln(stderr, "rootgate:", err)
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if len(argv) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	return runCommand(o, argv, stdin, stdout, stderr)
}

// parseRun reads options up to the command. "--" ends them; a token that does not start with "-"
// starts the command.
func parseRun(args []string) (runOpts, []string, error) {
	var o runOpts
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			return o, args[i+1:], nil
		}
		if !strings.HasPrefix(a, "-") {
			return o, args[i:], nil
		}
		name, val, hasVal := strings.Cut(a, "=")
		next := func() (string, error) {
			if hasVal {
				return val, nil
			}
			i++
			if i >= len(args) {
				return "", fmt.Errorf("%s needs a value", name)
			}
			return args[i], nil
		}
		switch name {
		case "--cwd":
			v, err := next()
			if err != nil {
				return o, nil, err
			}
			o.cwd = v
		case "--timeout":
			v, err := next()
			if err != nil {
				return o, nil, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return o, nil, fmt.Errorf("--timeout needs a positive number of seconds")
			}
			o.timeout = n
		case "--stdin":
			if hasVal {
				return o, nil, fmt.Errorf("--stdin takes no value")
			}
			o.stdin = true
		default:
			return o, nil, fmt.Errorf("unknown option %s", name)
		}
		i++
	}
	return o, nil, nil
}

func connect() (net.Conn, error) {
	return net.Dial("unix", socketPath())
}

// notRunningErr reports whether err means the daemon socket is absent or refuses connections.
func notRunningErr(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)
}

func runCommand(o runOpts, argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cwd := o.cwd
	if cwd == "" {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintln(stderr, "rootgate:", err)
			return 126
		}
		cwd = wd
	}
	abs, err := filepath.Abs(cwd)
	if err != nil {
		fmt.Fprintln(stderr, "rootgate:", err)
		return 126
	}
	conn, err := connect()
	if err != nil {
		if notRunningErr(err) {
			fmt.Fprintln(stderr, "rootgate:", notRunning)
			return 127
		}
		fmt.Fprintln(stderr, "rootgate:", err)
		return 126
	}
	defer conn.Close()

	env := map[string]string{}
	for _, k := range []string{"LANG", "TERM"} {
		if v := os.Getenv(k); v != "" {
			env[k] = v
		}
	}
	if err := proto.Encode(conn, proto.Msg{Type: "run", Argv: argv, Cwd: abs, Env: env, Stdin: o.stdin, Timeout: o.timeout}); err != nil {
		fmt.Fprintln(stderr, "rootgate: connection to rootgated lost")
		return 126
	}
	if o.stdin {
		go forwardStdin(conn, stdin)
	}
	dec := proto.NewDecoder(conn)
	waiting := false
	for {
		var m proto.Msg
		if err := dec.Decode(&m); err != nil {
			fmt.Fprintln(stderr, "rootgate: connection to rootgated lost")
			return 126
		}
		switch m.Type {
		case "waiting":
			if !waiting {
				fmt.Fprintf(stderr, "rootgate: waiting for approval (desk), request %d\n", m.ID)
				waiting = true
			}
		case "out":
			if m.Fd == 2 {
				stderr.Write(m.Data)
			} else {
				stdout.Write(m.Data)
			}
		case "exit":
			return finishRun(m, o, stderr)
		}
	}
}

// finishRun turns the final message into the exit code and, for refusals, a line on stderr.
func finishRun(m proto.Msg, o runOpts, stderr io.Writer) int {
	code := 126
	if m.Code != nil {
		code = *m.Code
	}
	switch m.Reason {
	case "ok":
		return code
	case "timeout":
		when := "8 min"
		if o.timeout > 0 {
			when = fmt.Sprintf("%ds", o.timeout)
		}
		fmt.Fprintf(stderr, "rootgate: no answer in %s\n", when)
	default:
		msg := m.Msg
		if msg == "" {
			msg = m.Reason
		}
		fmt.Fprintln(stderr, "rootgate:", msg)
	}
	return code
}

// forwardStdin sends the caller's stdin to the daemon, then in_eof.
func forwardStdin(conn net.Conn, in io.Reader) {
	buf := make([]byte, 32<<10)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			if proto.Encode(conn, proto.Msg{Type: "in", Data: append([]byte(nil), buf[:n]...)}) != nil {
				return
			}
		}
		if err != nil {
			proto.Encode(conn, proto.Msg{Type: "in_eof"})
			return
		}
	}
}

func subcommand(args []string, stdout, stderr io.Writer) int {
	req := proto.Msg{}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		req.Type = "list"
	case "log":
		req.Type, req.N = "log", 20
		rest := args[1:]
		if len(rest) == 2 && rest[0] == "-n" {
			n, err := strconv.Atoi(rest[1])
			if err != nil || n <= 0 {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			req.N = n
		} else if len(rest) != 0 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
	case "remove":
		if len(args) != 2 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		req.Type, req.Pattern = "remove", args[1]
	case "reload":
		req.Type = "reload"
	case "doctor":
		return doctor(stdout, stderr)
	}
	r, code := roundTrip(req, stderr)
	if code != 0 {
		return code
	}
	for _, l := range r.Lines {
		fmt.Fprintln(stdout, l)
	}
	if r.OK == nil || !*r.OK {
		fmt.Fprintln(stderr, "rootgate:", r.Error)
		return 1
	}
	return 0
}

// roundTrip sends one control request and reads its result. A non-zero code is returned when
// the daemon could not be reached.
func roundTrip(req proto.Msg, stderr io.Writer) (proto.Msg, int) {
	conn, err := connect()
	if err != nil {
		if notRunningErr(err) {
			fmt.Fprintln(stderr, "rootgate:", notRunning)
			return proto.Msg{}, 127
		}
		fmt.Fprintln(stderr, "rootgate:", err)
		return proto.Msg{}, 126
	}
	defer conn.Close()
	if err := proto.Encode(conn, req); err != nil {
		fmt.Fprintln(stderr, "rootgate:", err)
		return proto.Msg{}, 126
	}
	var r proto.Msg
	if err := proto.NewDecoder(conn).Decode(&r); err != nil {
		fmt.Fprintln(stderr, "rootgate: connection to rootgated lost")
		return proto.Msg{}, 126
	}
	return r, 0
}

// doctor prints the daemon's checks; exit 1 if any line is a FAIL.
func doctor(stdout, stderr io.Writer) int {
	r, code := roundTrip(proto.Msg{Type: "doctor"}, stderr)
	if code == 127 {
		fmt.Fprintln(stdout, "FAIL "+notRunning)
		return 127
	}
	if code != 0 {
		return code
	}
	failed := false
	for _, l := range r.Lines {
		fmt.Fprintln(stdout, l)
		if strings.HasPrefix(l, "FAIL") {
			failed = true
		}
	}
	if failed {
		return 1
	}
	return 0
}
