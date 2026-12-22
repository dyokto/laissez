// Package proxy is the forward proxy agents send HTTPS traffic through.
//
// Agents open tunnels with CONNECT (RFC 9110 §9.3.6). A tunnel to a host
// the agent's policy does not name, or that the PDP (if one is configured)
// does not allow, is refused with 403 before any byte reaches the host. A
// tunnel to an allowed host without credential brokering is spliced as is.
// A tunnel to a host where laissez injects a credential is terminated with
// a certificate from the in-memory CA, each request is checked, its
// Authorization header replaced with a freshly minted one, and forwarded
// over a new, verified TLS connection.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"github.com/dyokto/laissez/internal/audit"
	"github.com/dyokto/laissez/internal/ca"
	"github.com/dyokto/laissez/internal/destination"
	"github.com/dyokto/laissez/internal/github"
	"github.com/dyokto/laissez/internal/identity"
	"github.com/dyokto/laissez/internal/pdp"
	"github.com/dyokto/laissez/internal/policy"
)

const (
	// proxyAuthorizationLengthMax bounds the Proxy-Authorization header.
	proxyAuthorizationLengthMax = 8 << 10
	// headerBytesMax bounds request headers inside an intercepted tunnel.
	headerBytesMax = 64 << 10
	// readHeaderTimeout bounds reading request headers.
	readHeaderTimeout = 10 * time.Second
	// idleTimeout closes an idle intercepted connection.
	idleTimeout = 90 * time.Second
	// tunnelIdleTimeout closes a spliced tunnel when no byte has moved in
	// either direction for this long. It is longer than idleTimeout because
	// a tunnel can carry anything, including a quiet long poll.
	tunnelIdleTimeout = 5 * time.Minute
)

// Options wire a Proxy. CA and GitHub may be nil when no agent's policy
// needs interception. PDP is nil unless [pdp] is configured.
type Options struct {
	Verifier *identity.Verifier
	Local    *identity.LocalMapper
	Policy   *policy.Policy
	PDP      *pdp.Client
	CA       *ca.Authority
	GitHub   *github.Client
	Upstream *Upstream
	Audit    *audit.Logger
	Log      *slog.Logger
	Now      func() time.Time
}

// Proxy is an http.Handler for the proxy listeners.
type Proxy struct {
	opts    Options
	reverse *httputil.ReverseProxy
}

// New returns a Proxy.
func New(opts Options) *Proxy {
	p := &Proxy{opts: opts}
	p.reverse = &httputil.ReverseProxy{
		Rewrite:      rewrite,
		Transport:    opts.Upstream.Transport(),
		ErrorHandler: p.upstreamError,
		ErrorLog:     slog.NewLogLogger(opts.Log.Handler(), slog.LevelWarn),
	}
	return p
}

type peerKey struct{}

type peerResult struct {
	identity identity.Identity
	err      error
}

// ConnContext authenticates Unix socket peers once per connection. Use it
// as http.Server.ConnContext on every proxy listener.
func (p *Proxy) ConnContext(ctx context.Context, conn net.Conn) context.Context {
	if _, ok := conn.(*net.UnixConn); !ok {
		return ctx
	}
	if p.opts.Local == nil {
		return context.WithValue(ctx, peerKey{}, peerResult{
			err: errors.New("no local identities configured"),
		})
	}
	id, err := p.opts.Local.Resolve(conn)
	return context.WithValue(ctx, peerKey{}, peerResult{identity: id, err: err})
}

// ServeHTTP handles one request on a proxy listener. Only CONNECT is
// served: laissez never forwards plain-text HTTP.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	event := audit.Event{Method: r.Method}
	if r.Method != http.MethodConnect {
		p.deny(w, event, http.StatusMethodNotAllowed, "only CONNECT is supported")
		return
	}
	dest, err := destination.ParseConnectTarget(r.RequestURI)
	if err != nil {
		p.deny(w, event, http.StatusBadRequest, "malformed CONNECT target")
		return
	}
	event.Destination = dest.String()
	id, err := p.identify(r)
	if err != nil {
		p.opts.Log.Info("unauthenticated CONNECT", "destination", dest.String(), "error", err)
		w.Header().Set("Proxy-Authenticate", `Bearer realm="laissez"`)
		p.deny(w, event, http.StatusProxyAuthRequired, "no valid agent identity")
		return
	}
	event.Agent = id.ID.String()
	event.IdentityMethod = string(id.Method)
	if p.opts.PDP != nil && !p.askPDP(w, r, &event, id, dest) {
		return
	}
	if p.opts.Policy.Agent(id.ID) == nil {
		p.deny(w, event, http.StatusForbidden, "SPIFFE ID not in policy")
		return
	}
	route := p.opts.Policy.Route(id.ID, dest)
	switch route.Kind {
	case policy.KindTunnel:
		p.tunnel(w, r, event, dest, id.Expires)
	case policy.KindGitHubAPI, policy.KindGitHubGit:
		p.interceptConnect(w, r, event, session{identity: id, dest: dest, route: route})
	default:
		p.deny(w, event, http.StatusForbidden, "destination not in policy")
	}
}

// askPDP asks the PDP about every authenticated CONNECT, before the local
// policy, so that the PDP's audit log holds every egress request. It
// reports whether the CONNECT may go on; if not, the response has been
// written. No decision (PDP down, timeout, a response that is not a
// Decision) refuses the CONNECT with 503. The evaluation's request id goes
// into event, and so into every record of this CONNECT.
func (p *Proxy) askPDP(w http.ResponseWriter, r *http.Request, event *audit.Event,
	id identity.Identity, dest destination.Destination) bool {
	decision, err := p.opts.PDP.EvaluateConnect(r.Context(), id.ID, dest)
	event.PDPRequestID = decision.RequestID
	if err != nil {
		p.opts.Log.Warn("no PDP decision", "agent", id.ID.String(),
			"destination", dest.String(), "pdp_request_id", decision.RequestID, "error", err)
		failed := *event
		failed.Decision = audit.DecisionError
		failed.Status = http.StatusServiceUnavailable
		failed.Reason = "no decision from PDP"
		p.record(failed)
		http.Error(w, failed.Reason, failed.Status)
		return false
	}
	if !decision.Allow {
		p.deny(w, *event, http.StatusForbidden, "denied by PDP")
		return false
	}
	return true
}

// identify establishes the agent identity from, in this order, the Unix
// peer, the TLS client certificate, and a Proxy-Authorization bearer
// JWT-SVID. If more than one is present they must name the same SPIFFE ID.
func (p *Proxy) identify(r *http.Request) (identity.Identity, error) {
	var found []identity.Identity
	if v, ok := r.Context().Value(peerKey{}).(peerResult); ok {
		if v.err != nil {
			return identity.Identity{}, v.err
		}
		found = append(found, v.identity)
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		id, err := p.opts.Verifier.VerifyX509SVID(r.TLS.PeerCertificates)
		if err != nil {
			return identity.Identity{}, err
		}
		found = append(found, id)
	}
	if header := r.Header.Get("Proxy-Authorization"); header != "" {
		token, err := bearerToken(header)
		if err != nil {
			return identity.Identity{}, err
		}
		id, err := p.opts.Verifier.VerifyJWTSVID(token)
		if err != nil {
			return identity.Identity{}, err
		}
		found = append(found, id)
	}
	if len(found) == 0 {
		return identity.Identity{}, identity.ErrUnauthenticated
	}
	for _, id := range found[1:] {
		if id.ID != found[0].ID {
			return identity.Identity{}, errors.New("conflicting agent identities")
		}
	}
	return earliestExpiry(found), nil
}

func earliestExpiry(ids []identity.Identity) identity.Identity {
	out := ids[0]
	for _, id := range ids[1:] {
		if !id.Expires.IsZero() && (out.Expires.IsZero() || id.Expires.Before(out.Expires)) {
			out = id
		}
	}
	return out
}

// bearerToken reads "Bearer <token>" (RFC 6750 §2.1). The scheme is case
// insensitive (RFC 9110 §11.1).
func bearerToken(header string) (string, error) {
	if len(header) > proxyAuthorizationLengthMax {
		return "", errors.New("Proxy-Authorization too long")
	}
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", errors.New("Proxy-Authorization is not a bearer token")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("empty bearer token")
	}
	return token, nil
}

func (p *Proxy) deny(w http.ResponseWriter, event audit.Event, status int, reason string) {
	event.Decision = audit.DecisionDeny
	event.Status = status
	event.Reason = reason
	p.record(event)
	http.Error(w, reason, status)
}

func (p *Proxy) record(event audit.Event) bool {
	if err := p.opts.Audit.Log(event); err != nil {
		p.opts.Log.Error("audit write failed", "error", err)
		return false
	}
	return true
}

// allowConnect records the CONNECT decision and hijacks the connection.
// It returns nil if anything failed; the response has then been written.
func (p *Proxy) allowConnect(w http.ResponseWriter, event audit.Event, reason string) net.Conn {
	event.Decision = audit.DecisionAllow
	event.Reason = reason
	event.Status = http.StatusOK
	// No audit record, no tunnel.
	if !p.record(event) {
		http.Error(w, "audit unavailable", http.StatusInternalServerError)
		return nil
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connection cannot be hijacked", http.StatusInternalServerError)
		return nil
	}
	conn, buffered, err := hijacker.Hijack()
	if err != nil {
		p.opts.Log.Warn("hijack failed", "error", err)
		return nil
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		_ = conn.Close()
		return nil
	}
	if buffered.Reader.Buffered() > 0 {
		return &bufferedConn{Conn: conn, reader: buffered.Reader}
	}
	return conn
}

// bufferedConn reads first from bytes the HTTP server already buffered.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

// CloseWrite half-closes the underlying connection when it supports that.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}
