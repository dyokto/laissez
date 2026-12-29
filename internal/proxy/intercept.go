package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/dyokto/laissez/internal/audit"
	"github.com/dyokto/laissez/internal/destination"
	"github.com/dyokto/laissez/internal/github"
	"github.com/dyokto/laissez/internal/identity"
	"github.com/dyokto/laissez/internal/policy"
)

// session is one intercepted CONNECT tunnel.
type session struct {
	identity identity.Identity
	dest     destination.Destination
	route    policy.Route
}

// interceptConnect terminates the agent's TLS for an intercepted host and
// serves HTTP/1.1 requests on it.
func (p *Proxy) interceptConnect(w http.ResponseWriter, r *http.Request, event audit.Event,
	s session) {
	if p.opts.CA == nil || p.opts.GitHub == nil {
		// policy.New only routes here when [github] is configured, and the
		// CA exists whenever policy has intercept hosts.
		p.deny(w, event, http.StatusInternalServerError, "interception not configured")
		return
	}
	client := p.allowConnect(w, event, "intercept")
	if client == nil {
		return
	}
	tlsConn := tls.Server(client, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			// The agent must ask for the host it named in CONNECT.
			if hello.ServerName != "" && !strings.EqualFold(hello.ServerName, s.dest.Host) {
				return nil, fmt.Errorf("SNI %q does not match CONNECT host", hello.ServerName)
			}
			return p.opts.CA.Leaf(s.dest.Host)
		},
	})
	ctx, cancel := context.WithTimeout(r.Context(), tlsHandshakeTimeout)
	err := tlsConn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		p.opts.Log.Info("agent TLS handshake failed", "destination", s.dest.String(), "error", err)
		_ = tlsConn.Close()
		return
	}
	server := &http.Server{
		Handler:           p.interceptHandler(s),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    headerBytesMax,
		ErrorLog:          slog.NewLogLogger(p.opts.Log.Handler(), slog.LevelWarn),
	}
	// The connection ends when the identity that opened it expires, like a
	// pass-through tunnel, so a keep-alive connection or a long request
	// does not outlive it. authorizeIntercepted still checks each request.
	lifetime := r.Context()
	if !s.identity.Expires.IsZero() {
		var end context.CancelFunc
		lifetime, end = context.WithDeadline(lifetime, s.identity.Expires)
		defer end()
	}
	stop := context.AfterFunc(lifetime, func() { _ = tlsConn.Close() })
	defer stop()
	_ = server.Serve(newSingleConnListener(tlsConn))
}

// injection carries the credential from the handler to rewrite.
type injection struct {
	authorization string
	dest          destination.Destination
	failed        atomic.Bool
}

type injectionKey struct{}

func (p *Proxy) interceptHandler(s session) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		event := audit.Event{
			Agent:          s.identity.ID.String(),
			IdentityMethod: string(s.identity.Method),
			Destination:    s.dest.String(),
			Method:         r.Method,
			Path:           r.URL.Path,
			CredentialKind: audit.CredentialGitHubApp,
		}
		authorization, status, reason := p.authorizeIntercepted(r, s, &event)
		if status != 0 {
			w.Header().Set("Connection", "close")
			p.deny(w, event, status, reason)
			return
		}
		event.Decision = audit.DecisionAllow
		if !p.record(event) {
			http.Error(w, "audit unavailable", http.StatusInternalServerError)
			return
		}
		inj := &injection{authorization: authorization, dest: s.dest}
		ctx := context.WithValue(r.Context(), injectionKey{}, inj)
		p.reverse.ServeHTTP(w, r.WithContext(ctx))
		if inj.failed.Load() {
			event.Decision = audit.DecisionError
			event.Status = http.StatusBadGateway
			event.Reason = "upstream request failed"
			event.TokenSHA256 = ""
			p.record(event)
		}
	})
}

// authorizeIntercepted checks one request inside an intercepted tunnel and
// mints its credential. A non-zero status means deny.
func (p *Proxy) authorizeIntercepted(r *http.Request, s session,
	event *audit.Event) (string, int, string) {
	if !s.identity.Valid(p.opts.Now()) {
		return "", http.StatusUnauthorized, "agent identity expired"
	}
	if !brokeredMethod(r.Method) {
		return "", http.StatusMethodNotAllowed, "method not brokered"
	}
	// A target such as "x:/path" parses with an empty or partial Path, so the
	// checks below and the audit log would not see what is sent upstream.
	if r.URL.Opaque != "" || !strings.HasPrefix(r.URL.Path, "/") {
		return "", http.StatusBadRequest, "request target has no path"
	}
	if !hostMatches(r.Host, s.dest) {
		// RFC 9110 §15.5.20: the request was sent to a server that is not
		// the one this connection was opened for.
		return "", http.StatusMisdirectedRequest, "Host does not match CONNECT target"
	}
	if s.route.Kind == policy.KindGitHubGit &&
		!github.IsGitSmartHTTPPath(r.Method, r.URL.Path, r.URL.RawQuery) {
		return "", http.StatusForbidden, "only git smart HTTP is brokered on this host"
	}
	// The token is laissez's to revoke: other requests share it.
	if s.route.Kind == policy.KindGitHubAPI &&
		strings.EqualFold(path.Clean(r.URL.Path), "/installation/token") {
		return "", http.StatusForbidden, "the installation token endpoint is not brokered"
	}
	scope := s.route.GitHub
	event.Scope = github.ScopeKey(scope)
	token, err := p.opts.GitHub.Token(r.Context(), scope)
	if err != nil {
		p.opts.Log.Warn("mint failed", "agent", event.Agent, "error", err)
		return "", http.StatusBadGateway, "credential minting failed"
	}
	event.TokenSHA256 = audit.TokenHash(token.Value)
	if s.route.Kind == policy.KindGitHubGit {
		return github.GitAuthorization(token.Value), 0, ""
	}
	return github.APIAuthorization(token.Value), 0, ""
}

// brokeredMethod allows the methods REST APIs and git smart HTTP use. A
// CONNECT or TRACE inside an intercepted tunnel never gets a credential.
func brokeredMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

// hostMatches checks the Host header (RFC 9110 §7.2) against the CONNECT
// target. A port, if given, must match too.
func hostMatches(hostHeader string, dest destination.Destination) bool {
	host, port := hostHeader, ""
	if i := strings.LastIndexByte(hostHeader, ':'); i >= 0 {
		host, port = hostHeader[:i], hostHeader[i+1:]
	}
	if !strings.EqualFold(host, dest.Host) {
		return false
	}
	if port == "" {
		return true
	}
	return port == strconv.FormatUint(uint64(dest.Port), 10)
}

// rewrite sends the request to the CONNECT target over TLS, replacing any
// Authorization header with the minted one. Bodies are not touched.
func rewrite(pr *httputil.ProxyRequest) {
	pr.Out.Header.Del("Authorization")
	pr.Out.Header.Del("Proxy-Authorization")
	inj, ok := pr.In.Context().Value(injectionKey{}).(*injection)
	if !ok {
		// Unreachable: every request reaches rewrite through
		// interceptHandler. Make the transport fail rather than send.
		pr.Out.URL.Host = ""
		return
	}
	pr.Out.URL.Scheme = "https"
	pr.Out.URL.Host = inj.dest.String()
	pr.Out.Host = inj.dest.Host
	if inj.dest.Port != 443 {
		pr.Out.Host = inj.dest.String()
	}
	pr.Out.Header.Set("Authorization", inj.authorization)
}

func (p *Proxy) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	if inj, ok := r.Context().Value(injectionKey{}).(*injection); ok {
		inj.failed.Store(true)
	}
	if !errors.Is(err, context.Canceled) {
		p.opts.Log.Warn("upstream request failed", "error", err)
	}
	w.WriteHeader(http.StatusBadGateway)
}

// singleConnListener hands one connection to http.Server.Serve, then
// blocks Accept until that connection is closed, so Serve returns only
// when the tunnel is done.
type singleConnListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{conn: conn, done: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var first net.Conn
	l.once.Do(func() { first = &notifyConn{Conn: l.conn, done: l.done} })
	if first != nil {
		return first, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// notifyConn closes done when the connection is closed.
type notifyConn struct {
	net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { close(c.done) })
	return err
}
