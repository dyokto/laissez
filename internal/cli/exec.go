package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/dyokto/laissez/internal/launch"
	"github.com/dyokto/laissez/internal/proxy"
)

const (
	envAppID   = "LAISSEZ_GITHUB_APP_ID"
	envKeyFile = "LAISSEZ_GITHUB_APP_KEY_FILE"
	// exitNotStarted is the shell's code for a command it could not run.
	exitNotStarted = 127
)

func runExec(ctx context.Context, args []string, stdout, stderr io.Writer,
	getenv func(string) string) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var repositories, permissions []string
	fs.Func("repo", "repository the command may use, owner/name (repeatable)",
		appendTo(&repositories))
	fs.Func("allow", "GitHub permission, such as contents=write (repeatable)",
		appendTo(&permissions))
	appID := fs.String("app-id", getenv(envAppID), "GitHub App ID, or $"+envAppID)
	keyFile := fs.String("app-key", getenv(envKeyFile),
		"GitHub App private key file, or $"+envKeyFile)
	auditFile := fs.String("audit", defaultAuditFile(getenv), "audit log (JSON Lines)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	scope, err := launch.NewScope(repositories, permissions)
	switch {
	case err != nil:
	case fs.NArg() == 0:
		err = fmt.Errorf("no command: laissez exec --repo owner/name -- <command>")
	case *appID == "" || *keyFile == "":
		err = fmt.Errorf("a GitHub App is required: --app-id and --app-key, or $%s and $%s",
			envAppID, envKeyFile)
	case *auditFile == "":
		err = fmt.Errorf("--audit <file> is required when HOME is not set")
	}
	if err != nil {
		fmt.Fprintf(stderr, "laissez exec: %v\n", err)
		return 2
	}
	fmt.Fprintf(stderr, "laissez: %s for %v, audit log %s\n", scope.PermissionList(),
		repositories, *auditFile)
	code, err := launch.Run(ctx, launch.Options{
		Scope: scope, AppID: *appID, PrivateKeyFile: *keyFile, AuditFile: *auditFile,
		Command: fs.Args(), Environ: os.Environ(),
		Stdin: os.Stdin, Stdout: stdout, Stderr: stderr,
		Upstream: &proxy.Upstream{}, Log: slog.New(slog.NewTextHandler(stderr,
			&slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		fmt.Fprintf(stderr, "laissez exec: %v\n", err)
		return exitNotStarted
	}
	return code
}

func appendTo(list *[]string) func(string) error {
	return func(v string) error {
		*list = append(*list, v)
		return nil
	}
}

// defaultAuditFile is under the XDG state directory
// (https://specifications.freedesktop.org/basedir-spec/latest/).
func defaultAuditFile(getenv func(string) string) string {
	state := getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(state) {
		home := getenv("HOME")
		if home == "" {
			return ""
		}
		state = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(state, "laissez", "exec.jsonl")
}
