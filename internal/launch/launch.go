// Package launch runs one command with GitHub access limited to the named
// repositories ("laissez exec").
//
// The command gets no GitHub credential. git reaches github.com through a
// loopback proxy and gh reaches api.github.com through a Unix socket; both
// are served by this process, which puts an installation token for exactly
// those repositories on each request. The token is revoked when the command
// ends.
package launch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/dyokto/laissez/internal/audit"
	"github.com/dyokto/laissez/internal/ca"
	"github.com/dyokto/laissez/internal/config"
	"github.com/dyokto/laissez/internal/github"
	"github.com/dyokto/laissez/internal/identity"
	"github.com/dyokto/laissez/internal/policy"
	"github.com/dyokto/laissez/internal/proxy"
	"github.com/dyokto/laissez/internal/spiffeid"
)

const (
	// runID names the child in the audit log. It is a label: the child
	// proves itself with the run token, not with an SVID.
	runID = "spiffe://laissez.invalid/exec"
	// setupTimeout bounds the GitHub calls made before the command starts
	// and the revocation after it ends.
	setupTimeout = 30 * time.Second
	// readHeaderTimeout and headerBytesMax bound requests from the child.
	readHeaderTimeout = 10 * time.Second
	headerBytesMax    = 64 << 10
	runTokenBytes     = 32
	apiHost           = "api.github.com"
	gitHost           = "github.com"
)

// Options is one "laissez exec".
type Options struct {
	Scope          Scope
	AppID          string
	PrivateKeyFile string
	// AuditFile gets one JSON line per request.
	AuditFile string
	Command   []string
	// Environ is this process's environment, from which the child's is made.
	Environ        []string
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	// Upstream is how GitHub is reached. The zero value is right outside
	// tests.
	Upstream *proxy.Upstream
	Log      *slog.Logger
}

// Run runs the command and returns its exit code. An error means the
// command was not started.
func Run(ctx context.Context, opts Options) (int, error) {
	key, err := readKey(opts.PrivateKeyFile)
	if err != nil {
		return 0, err
	}
	client := github.NewClient(opts.AppID, key, "https://"+apiHost, opts.Upstream.Client(),
		time.Now)
	var used issued
	client.OnMint(used.add)
	// The caller cancels ctx on SIGINT and SIGTERM. The other two would kill
	// this process before the command starts, and leave the token behind.
	ctx, stop := signal.NotifyContext(ctx, withHangup(syscall.SIGQUIT)...)
	defer stop()
	// Without this, a write to a closed stderr kills laissez before it revokes
	// the token. signal.Ignore would be inherited by the command.
	broken := make(chan os.Signal, 1)
	signal.Notify(broken, syscall.SIGPIPE)
	defer signal.Stop(broken)
	setup, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	scope, err := resolveScope(setup, client, opts.Scope)
	if err != nil {
		return 0, err
	}
	defer used.revoke(ctx, client, opts.Log)
	// Mint now, so that a missing permission stops here and not in the
	// middle of the command.
	if _, err := client.Token(setup, scope); err != nil {
		return 0, fmt.Errorf("%w (does the App have %s?)", err, opts.Scope.PermissionList())
	}

	dir, err := os.MkdirTemp("", "laissez-")
	if err != nil {
		return 0, fmt.Errorf("run directory: %w", err)
	}
	defer os.RemoveAll(dir)
	auditFile, err := openAudit(opts.AuditFile)
	if err != nil {
		return 0, err
	}
	defer auditFile.Close()
	b, err := startBroker(ctx, dir, scope, client, auditFile, opts)
	if err != nil {
		return 0, err
	}
	defer b.close()
	environ := childEnviron(opts.Environ, b.child)
	if err := checkGit(setup, environ, b.child); err != nil {
		return 0, err
	}
	return runCommand(ctx, opts, environ)
}

// issued holds the tokens minted during one run.
type issued struct {
	mu     sync.Mutex
	tokens []github.Token
}

func (i *issued) add(t github.Token) {
	i.mu.Lock()
	defer i.mu.Unlock()
	now := time.Now()
	i.tokens = slices.DeleteFunc(i.tokens, func(old github.Token) bool {
		return !old.ExpiresAt.After(now)
	})
	i.tokens = append(i.tokens, t)
}

// revoke makes the tokens useless as soon as the command is over. Failing
// to is not fatal: a token expires within the hour.
func (i *issued) revoke(ctx context.Context, client *github.Client, log *slog.Logger) {
	client.Drain()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), setupTimeout)
	defer cancel()
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, t := range i.tokens {
		if err := client.Revoke(ctx, t); err != nil {
			log.Warn("token not revoked; it expires within an hour", "error", err)
		}
	}
}

func openAudit(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit directory: %w", err)
	}
	//nolint:gosec // the operator names the audit file
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit file: %w", err)
	}
	return f, nil
}

// broker is the proxy and the API socket of one run.
type broker struct {
	// cancel ends open CONNECT tunnels, which http.Server.Close leaves.
	cancel  context.CancelFunc
	servers []*http.Server
	wg      sync.WaitGroup
	child   child
}

func startBroker(ctx context.Context, dir string, scope *policy.GitHubScope,
	client *github.Client, auditLog io.Writer, opts Options) (*broker, error) {
	id, err := spiffeid.Parse(runID)
	if err != nil {
		return nil, err
	}
	pol, err := policy.New(&config.Config{
		GitHub: &config.GitHub{APIHost: apiHost, GitHost: gitHost},
		Agents: []config.Agent{{SPIFFEID: runID, GitHub: &config.AgentGitHub{
			InstallationID: scope.InstallationID,
			Repositories:   scope.Repositories,
			Permissions:    scope.Permissions,
		}}},
	})
	if err != nil {
		return nil, err
	}
	authority, err := ca.New(pol.InterceptHosts(), time.Now)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, runTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("run token: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("own path: %w", err)
	}
	// Ctrl-C cancels ctx, but the command may carry on after it and still
	// needs the broker.
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	b := &broker{cancel: cancel, child: child{
		sshCommand:   shellQuote(self) + " " + GitSSHArg,
		runToken:     hex.EncodeToString(raw),
		caFile:       filepath.Join(dir, "ca.pem"),
		ghConfigDir:  filepath.Join(dir, "gh"),
		repositories: opts.Scope.fullNames(),
	}}
	socket := filepath.Join(dir, "api.sock")
	if err := b.writeFiles(authority.CertPEM(), socket); err != nil {
		return nil, err
	}
	p := proxy.New(proxy.Options{
		Policy: pol, CA: authority, GitHub: client, Upstream: opts.Upstream,
		Audit: audit.New(auditLog, time.Now), Log: opts.Log, Now: time.Now,
	})
	who := identity.Identity{ID: id, Method: identity.MethodRunToken}
	var listen net.ListenConfig
	tcp, err := listen.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("proxy listener: %w", err)
	}
	unix, err := listen.Listen(ctx, "unix", socket)
	if err != nil {
		_ = tcp.Close()
		return nil, fmt.Errorf("API socket: %w", err)
	}
	b.child.proxyAddr = tcp.Addr().String()
	b.serve(ctx, tcp, p.RunConnectHandler(who, b.child.runToken), opts.Log)
	b.serve(ctx, unix, p.RunAPIHandler(who, b.child.runToken), opts.Log)
	return b, nil
}

// writeFiles writes what git and gh read. dir is mode 0700.
func (b *broker) writeFiles(caPEM []byte, socket string) error {
	if err := os.WriteFile(b.child.caFile, caPEM, 0o600); err != nil {
		return fmt.Errorf("CA certificate: %w", err)
	}
	if err := os.Mkdir(b.child.ghConfigDir, 0o700); err != nil {
		return fmt.Errorf("gh configuration: %w", err)
	}
	// %q is a valid YAML double-quoted scalar for a file path.
	cfg := fmt.Sprintf("version: \"1\"\ngit_protocol: https\nhttp_unix_socket: %q\n", socket)
	err := os.WriteFile(filepath.Join(b.child.ghConfigDir, "config.yml"), []byte(cfg), 0o600)
	if err != nil {
		return fmt.Errorf("gh configuration: %w", err)
	}
	return nil
}

func (b *broker) serve(ctx context.Context, ln net.Listener, h http.Handler,
	log *slog.Logger) {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		MaxHeaderBytes:    headerBytesMax,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	b.servers = append(b.servers, srv)
	b.wg.Go(func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("listener failed", "error", err)
		}
	})
}

func (b *broker) close() {
	b.cancel()
	for _, srv := range b.servers {
		_ = srv.Close()
	}
	b.wg.Wait()
}

// runCommand runs the command in the foreground. The terminal sends Ctrl-C
// and Ctrl-\ to the command as well, so SIGINT and SIGQUIT are left to it; SIGTERM and SIGHUP reach
// only this process and are passed on.
func runCommand(ctx context.Context, opts Options, environ []string) (int, error) {
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, withHangup(os.Interrupt, syscall.SIGQUIT, syscall.SIGTERM)...)
	defer signal.Stop(signals)
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	//nolint:gosec // running the operator's command is the point
	cmd := exec.CommandContext(context.WithoutCancel(ctx), opts.Command[0], opts.Command[1:]...)
	cmd.Env = environ
	cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.Stdin, opts.Stdout, opts.Stderr
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case s := <-signals:
			if s != os.Interrupt && s != syscall.SIGQUIT {
				_ = cmd.Process.Signal(s)
			}
		case err := <-done:
			return exitCode(cmd.ProcessState, err)
		}
	}
}

// withHangup adds SIGHUP to signals, unless it is ignored. nohup(1) starts
// laissez that way, and Notify would undo it.
func withHangup(signals ...os.Signal) []os.Signal {
	if signal.Ignored(syscall.SIGHUP) {
		return signals
	}
	return append(signals, syscall.SIGHUP)
}

// exitCode follows the shell: 128 plus the signal number if a signal ended
// the command.
func exitCode(state *os.ProcessState, err error) (int, error) {
	if state == nil {
		return 0, err
	}
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal()), nil
	}
	return state.ExitCode(), nil
}
