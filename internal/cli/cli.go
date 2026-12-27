// Package cli is the laissez command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dyokto/laissez/internal/aws"
	"github.com/dyokto/laissez/internal/config"
	"github.com/dyokto/laissez/internal/launch"
	"github.com/dyokto/laissez/internal/server"
)

const usage = `laissez: egress credential broker for AI agents

Usage:
  laissez run --config <file>     start the proxy (SIGHUP re-reads trust bundles)
  laissez exec --repo <owner/name> [--allow contents=write] -- <command>
                                  run a command whose git and gh use a token
                                  for that repository, which it never sees
  laissez check --config <file>   validate a configuration and exit
  laissez version                 print the version

Environment (run):
  AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN
      laissez's own AWS credentials, used only to sign STS AssumeRole.

Environment (exec):
  LAISSEZ_GITHUB_APP_ID, LAISSEZ_GITHUB_APP_KEY_FILE
      the GitHub App that tokens are minted with; not passed to the command.
`

// Run executes the command line and returns the process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer,
	getenv func(string) string, version string) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintln(stdout, "laissez", version)
		return 0
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "run":
		return runServer(ctx, args[1:], stdout, stderr, getenv)
	case "exec":
		return runExec(ctx, args[1:], stdout, stderr, getenv)
	case launch.GitSSHArg:
		// Run by git inside "laissez exec"; not for people, so not in usage.
		fmt.Fprintf(stderr, "laissez: %v\n", launch.GitSSH(ctx, args[1:]))
		return 1
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "laissez: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func parseConfigFlag(name string, args []string, stderr io.Writer) (string, bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "configuration file (TOML)")
	if err := fs.Parse(args); err != nil {
		return "", false
	}
	if *path == "" || fs.NArg() != 0 {
		fmt.Fprintf(stderr, "laissez %s: --config <file> is required\n", name)
		return "", false
	}
	return *path, true
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	path, ok := parseConfigFlag("check", args, stderr)
	if !ok {
		return 2
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(stderr, "laissez check: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "ok: %d agent(s)\n", len(cfg.Agents))
	return 0
}

func runServer(ctx context.Context, args []string, stdout, stderr io.Writer,
	getenv func(string) string) int {
	path, ok := parseConfigFlag("run", args, stderr)
	if !ok {
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	cfg, err := config.Load(path)
	if err != nil {
		log.Error("configuration rejected", "error", err)
		return 1
	}
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	env := server.Environment{
		AWS: aws.Credentials{
			AccessKeyID:     getenv("AWS_ACCESS_KEY_ID"),
			SecretAccessKey: getenv("AWS_SECRET_ACCESS_KEY"),
			SessionToken:    getenv("AWS_SESSION_TOKEN"),
		},
		Now:         time.Now,
		Log:         log,
		AuditWriter: stdout,
		Reload:      reload,
	}
	if cfg.AWS != nil && (env.AWS.AccessKeyID == "" || env.AWS.SecretAccessKey == "") {
		log.Error("[aws] is configured but AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY are not set")
		return 1
	}
	srv, err := server.New(cfg, env)
	if err != nil {
		log.Error("startup failed", "error", err)
		return 1
	}
	running, err := srv.Start(ctx)
	if err != nil {
		log.Error("listen failed", "error", err)
		return 1
	}
	log.Info("laissez listening", "proxy", running.ProxyAddr, "ca_cert", cfg.CA.CertFile,
		"aws_credentials", running.CredentialsURL)
	if err := running.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("listener failed", "error", err)
		return 1
	}
	return 0
}
