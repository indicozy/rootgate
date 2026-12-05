// Package proto is the NDJSON wire format shared by rootgate, rootgated and approver clients.
// Every message is one JSON object on one line.
package proto

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// MaxLine is the longest line a decoder accepts.
const MaxLine = 1 << 20

// ErrLineTooLong is returned for a line over MaxLine. The stream is unusable afterwards.
var ErrLineTooLong = errors.New("proto: line longer than 1 MiB")

// Msg is every message on every socket. Fields are used by message type; see the
// design notes in the plan. Zero values are omitted except Code, which is a pointer so exit 0 survives.
type Msg struct {
	Type          string            `json:"type"`
	ID            int               `json:"id,omitempty"`
	Argv          []string          `json:"argv,omitempty"`
	Cwd           string            `json:"cwd,omitempty"`
	Env           map[string]string `json:"env,omitempty"`
	Stdin         bool              `json:"stdin,omitempty"`
	Timeout       int               `json:"timeout,omitempty"`
	N             int               `json:"n,omitempty"`
	Pattern       string            `json:"pattern,omitempty"`
	Tier          int               `json:"tier,omitempty"`
	Channel       string            `json:"channel,omitempty"`
	Fd            int               `json:"fd,omitempty"`
	Data          []byte            `json:"data,omitempty"`
	Code          *int              `json:"code,omitempty"`
	Reason        string            `json:"reason,omitempty"`
	Msg           string            `json:"msg,omitempty"`
	IdleS         int               `json:"idle_s,omitempty"`
	Locked        bool              `json:"locked,omitempty"`
	Answer        string            `json:"answer,omitempty"`
	Asker         string            `json:"asker,omitempty"`
	AlwaysPattern string            `json:"always_pattern,omitempty"`
	Outcome       string            `json:"outcome,omitempty"`
	OK            *bool             `json:"ok,omitempty"`
	Error         string            `json:"error,omitempty"`
	Lines         []string          `json:"lines,omitempty"`
	// stdin payload summary on a prompt: the command reads exactly these bytes
	StdinPresent bool   `json:"stdin_present,omitempty"`
	StdinSize    int    `json:"stdin_size,omitempty"`
	StdinSHA     string `json:"stdin_sha256,omitempty"`
	StdinText    string `json:"stdin_text,omitempty"`
	// Scripts an interpreter will run, shown to the approver in full
	Scripts []ScriptInfo `json:"scripts,omitempty"`
	// AlwaysRefusedReason says, in plain words, why "Allow always" is not offered
	AlwaysRefusedReason string `json:"always_refused_reason,omitempty"`
	// UserPaths are the path operands (absolute) that a non-root user can change, existing or not:
	// the session could redirect them while the command runs
	UserPaths []string `json:"user_paths,omitempty"`
}

// ScriptInfo is a script an interpreter will run, bound by its content.
type ScriptInfo struct {
	Path   string `json:"path"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
	Text   string `json:"text"`
}

// Encode writes v as one line.
func Encode(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > MaxLine {
		return ErrLineTooLong
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// Decoder reads one message per line.
type Decoder struct{ r *bufio.Reader }

// NewDecoder wraps r.
func NewDecoder(r io.Reader) *Decoder {
	return &Decoder{bufio.NewReaderSize(r, 64<<10)}
}

// Decode reads the next line into v. It returns io.EOF at the end of the stream.
func (d *Decoder) Decode(v any) error {
	var line []byte
	for {
		chunk, err := d.r.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > MaxLine+1 {
			return ErrLineTooLong
		}
		if err == nil {
			break
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF && len(line) > 0 {
			break
		}
		return err
	}
	return json.Unmarshal(bytes.TrimSuffix(line, []byte("\n")), v)
}
