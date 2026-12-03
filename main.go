// Command laissez is an egress credential broker for AI agents.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/dyokto/laissez/internal/cli"
)

// version is set at link time by the release build.
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Getenv, version)
	stop()
	os.Exit(code)
}
