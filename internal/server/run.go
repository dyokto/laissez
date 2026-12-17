package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"

	"github.com/dyokto/laissez/internal/aws"
)

// Running is a started Server.
type Running struct {
	// ProxyAddr is the bound proxy TCP address.
	ProxyAddr string
	// CredentialsURL is the AWS container credentials URL, if enabled.
	CredentialsURL string

	ctx     context.Context
	cancel  context.CancelFunc
	servers []*http.Server
	errs    chan error
	wg      sync.WaitGroup
	cleanup func()
}

// Start binds every listener and serves until ctx is canceled. It also
// re-reads the trust bundle files on their refresh interval and on
// Environment.Reload.
func (s *Server) Start(ctx context.Context) (*Running, error) {
	ctx, cancel := context.WithCancel(ctx)
	r := &Running{ctx: ctx, cancel: cancel, errs: make(chan error, 3), cleanup: s.closeAudit}
	var listen net.ListenConfig
	ln, err := listen.Listen(ctx, "tcp", s.cfg.Proxy.Listen)
	if err != nil {
		cancel()
		return nil, s.closeOnError(fmt.Errorf("proxy.listen: %w", err))
	}
	if s.tlsConfig != nil {
		ln = tls.NewListener(ln, s.tlsConfig)
	}
	r.ProxyAddr = ln.Addr().String()
	r.serve(ln, s.newProxyServer(ctx))
	if s.cfg.Proxy.UnixSocket != "" {
		unixListener, err := listenUnix(ctx, s.cfg.Proxy.UnixSocket)
		if err != nil {
			r.shutdown()
			return nil, err
		}
		r.serve(unixListener, s.newProxyServer(ctx))
	}
	if s.credentials != nil {
		credentialsListener, err := listen.Listen(ctx, "tcp", s.cfg.AWS.CredentialsListen)
		if err != nil {
			r.shutdown()
			return nil, fmt.Errorf("aws.credentials_listen: %w", err)
		}
		r.CredentialsURL = "http://" + credentialsListener.Addr().String() + aws.CredentialsPath
		r.serve(credentialsListener, s.newHTTPServer(ctx, s.credentials))
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		s.bundles.Run(ctx, s.env.Reload)
	}()
	return r, nil
}

func (s *Server) closeAudit() {
	if s.auditFile != nil {
		_ = s.auditFile.Close()
	}
}

func (s *Server) newHTTPServer(ctx context.Context, h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		MaxHeaderBytes:    headerBytesMax,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          slog.NewLogLogger(s.env.Log.Handler(), slog.LevelWarn),
	}
}

func (s *Server) newProxyServer(ctx context.Context) *http.Server {
	srv := s.newHTTPServer(ctx, s.proxy)
	srv.ConnContext = s.proxy.ConnContext
	// CONNECT tunnels need HTTP/1.1; an empty map disables HTTP/2.
	srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	return srv
}

// listenUnix replaces a stale socket file, but never any other file.
func listenUnix(ctx context.Context, path string) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("proxy.unix_socket %s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("proxy.unix_socket: %w", err)
		}
	}
	var listen net.ListenConfig
	ln, err := listen.Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("proxy.unix_socket: %w", err)
	}
	// Any local user may connect; the peer's uid decides who it is, and an
	// unmapped uid is denied.
	if err := os.Chmod(path, 0o666); err != nil { //nolint:gosec // peer uid authenticates
		_ = ln.Close()
		return nil, fmt.Errorf("proxy.unix_socket: %w", err)
	}
	return ln, nil
}

func (r *Running) serve(ln net.Listener, srv *http.Server) {
	r.servers = append(r.servers, srv)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			r.errs <- err
		}
	}()
}

// Wait blocks until the context is canceled or a listener fails, then shuts
// every listener down.
func (r *Running) Wait() error {
	var err error
	select {
	case <-r.ctx.Done():
	case err = <-r.errs:
	}
	r.shutdown()
	return err
}

func (r *Running) shutdown() {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), shutdownTimeout)
	defer cancel()
	for _, srv := range r.servers {
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
	}
	// Stops the bundle refresher when a listener failed and ctx is live.
	r.cancel()
	r.wg.Wait()
	r.cleanup()
}
