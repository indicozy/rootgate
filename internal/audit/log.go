// Package audit writes rootgate's request log: one JSON object per line, rotated by size.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultMaxBytes is the size at which the log rotates (10 MiB).
const DefaultMaxBytes = 10 << 20

// Entry is one request, written when it ends.
type Entry struct {
	Time       time.Time `json:"time"`
	ID         int       `json:"id"`
	UID        int       `json:"uid"`
	Chain      []string  `json:"chain"`
	Argv       []string  `json:"argv"`
	Cwd        string    `json:"cwd"`
	Tier       int       `json:"tier"`
	Channel    string    `json:"channel,omitempty"`
	Answer     string    `json:"answer,omitempty"`
	Promoted   string    `json:"promoted,omitempty"`
	Exit       *int      `json:"exit,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	DurationMS int64     `json:"duration_ms"`

	// Event entries (not requests): "approver" for an approver hello, "warning" for anomalies.
	Event   string `json:"event,omitempty"`
	Pid     int    `json:"pid,omitempty"`
	Exe     string `json:"exe,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	Note    string `json:"note,omitempty"`
}

// Logger appends entries to Path. Rotation keeps Path.1 to Path.3.
type Logger struct {
	Path     string
	MaxBytes int64 // 0 means DefaultMaxBytes

	mu sync.Mutex
}

// Write appends one entry, rotating first if the entry would push the file over MaxBytes.
func (l *Logger) Write(e Entry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(l.Path), 0o750); err != nil {
		return err
	}
	max := l.MaxBytes
	if max <= 0 {
		max = DefaultMaxBytes
	}
	if st, err := os.Stat(l.Path); err == nil && st.Size() > 0 && st.Size()+int64(len(b)) > max {
		if err := l.rotate(); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(l.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func (l *Logger) rotate() error {
	os.Remove(l.Path + ".3")
	for i := 2; i >= 1; i-- {
		if err := os.Rename(l.Path+"."+strconv.Itoa(i), l.Path+"."+strconv.Itoa(i+1)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(l.Path, l.Path+".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// tooLongLine marks a line over maxTailLine that Tail skipped.
const (
	maxTailLine = 1 << 20
	tooLongLine = "\x00too-long"
)

// Tail returns the last n entries, reading the rotated file first if needed. A line over 1 MiB, or
// one that does not decode, is skipped and reported as an entry with a note; it never fails the read.
func (l *Logger) Tail(n int) ([]Entry, error) {
	var lines []string
	for _, p := range []string{l.Path + ".1", l.Path} {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		br := bufio.NewReader(f)
		for {
			line, tooLong, err := readLine(br)
			if err == io.EOF {
				break
			}
			if err != nil {
				f.Close()
				return nil, err
			}
			if tooLong {
				lines = append(lines, tooLongLine)
			} else if s := strings.TrimSpace(line); s != "" {
				lines = append(lines, s)
			}
		}
		f.Close()
	}
	if n >= 0 && len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	out := make([]Entry, 0, len(lines))
	for _, s := range lines {
		if s == tooLongLine {
			out = append(out, Entry{Note: "a log line longer than 1 MiB was skipped"})
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(s), &e); err != nil {
			out = append(out, Entry{Note: "an unreadable log line was skipped"})
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// readLine returns the next line without its newline. A line over maxTailLine is discarded
// (tooLong) rather than buffered. io.EOF means no more lines.
func readLine(br *bufio.Reader) (line string, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, isPrefix, rerr := br.ReadLine()
		if len(chunk) > 0 && !tooLong {
			if len(buf)+len(chunk) > maxTailLine {
				tooLong, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if rerr != nil {
			if rerr == io.EOF && (len(buf) > 0 || tooLong) {
				return string(buf), tooLong, nil
			}
			return "", false, rerr
		}
		if !isPrefix {
			return string(buf), tooLong, nil
		}
	}
}
