// Command rootgated is the root daemon: it runs approved commands as root.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"rootgate/internal/daemon"
)

func main() {
	cfg := daemon.Config{
		RequestSock:  "/run/rootgate/request.sock",
		ApproverSock: "/run/rootgate/approver.sock",
		PolicyPath:   "/etc/rootgate/policy.toml",
		LogPath:      "/var/log/rootgate/requests.jsonl",
		OwnerUID:     1000,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := daemon.Serve(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "rootgated:", err)
		if errors.Is(err, daemon.ErrPolicy) {
			os.Exit(78)
		}
		os.Exit(1)
	}
}
