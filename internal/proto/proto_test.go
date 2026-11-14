package proto

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	zero := 0
	in := []Msg{
		{Type: "out", Fd: 1, Data: []byte("hi\n")},
		{Type: "exit", Code: &zero, Reason: "ok"},
		{Type: "prompt", ID: 42, Tier: 2, Argv: []string{"dnf", "install", "x"}, Cwd: "/tmp", AlwaysPattern: "dnf install <pkg>..."},
	}
	var buf bytes.Buffer
	for _, m := range in {
		if err := Encode(&buf, m); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(buf.String(), `"data":"aGkK"`) {
		t.Errorf("data must be base64, got %s", buf.String())
	}
	if !strings.Contains(buf.String(), `"code":0`) {
		t.Errorf("exit code 0 must be encoded, got %s", buf.String())
	}
	d := NewDecoder(&buf)
	for i := range in {
		var got Msg
		if err := d.Decode(&got); err != nil {
			t.Fatalf("decode %d: %v", i, err)
		}
		if got.Type != in[i].Type || got.ID != in[i].ID || string(got.Data) != string(in[i].Data) {
			t.Errorf("message %d: got %+v, want %+v", i, got, in[i])
		}
	}
	if got := mustCode(t, in[1]); got != 0 {
		t.Errorf("exit code = %d", got)
	}
	var end Msg
	if err := d.Decode(&end); err != io.EOF {
		t.Errorf("after last line: %v, want io.EOF", err)
	}
}

func mustCode(t *testing.T, m Msg) int {
	t.Helper()
	if m.Code == nil {
		t.Fatal("code is nil")
	}
	return *m.Code
}

func TestOversizeLine(t *testing.T) {
	long := `{"type":"out","data":"` + strings.Repeat("a", MaxLine) + `"}` + "\n"
	d := NewDecoder(strings.NewReader(long))
	var m Msg
	err := d.Decode(&m)
	if !errors.Is(err, ErrLineTooLong) {
		t.Errorf("got %v, want ErrLineTooLong", err)
	}
}

func TestMalformedLine(t *testing.T) {
	d := NewDecoder(strings.NewReader("not json\n"))
	var m Msg
	if err := d.Decode(&m); err == nil {
		t.Error("malformed JSON must be an error")
	}
}
