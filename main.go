// Command laissez is an egress credential broker for AI agents.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/dyokto/laissez/internal/cli"
)

// version is set at link time by the release build.
var version = "dev"

// buildVersion returns the linked version, or the module version of a
// `go install` build.
func buildVersion(linked string, info *debug.BuildInfo) string {
	if linked != "dev" || info == nil || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return linked
	}
	return strings.TrimPrefix(info.Main.Version, "v")
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	info, _ := debug.ReadBuildInfo()
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Getenv, buildVersion(version, info))
	stop()
	os.Exit(code)
}
