package daemon

import (
	"net"
	"strings"
	"testing"

	"rootgate/internal/proto"
)

// A panic while serving a request becomes an error reply; the daemon keeps running.
func TestPanicBecomesErrorReply(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	d := &Daemon{}
	w := &writer{c: server}
	go d.serve(w, "test", func() { panic("boom") })
	var m proto.Msg
	if err := proto.NewDecoder(client).Decode(&m); err != nil {
		t.Fatal(err)
	}
	if m.Type != "exit" || m.Code == nil || *m.Code != 126 || !strings.Contains(m.Msg, "internal error") {
		t.Errorf("reply = %+v, want an internal-error exit", m)
	}
}
