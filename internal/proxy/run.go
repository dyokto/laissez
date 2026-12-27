package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"path"
	"strings"

	"github.com/dyokto/laissez/internal/audit"
	"github.com/dyokto/laissez/internal/identity"
	"github.com/dyokto/laissez/internal/policy"
)

// RunUser is the user name in the Basic credentials a "laissez exec" child
// sends to the proxy. The password is the run token.
const RunUser = "laissez"

// RunConnectHandler is the proxy for the child of one "laissez exec". The
// child proves itself with the run token as Basic proxy credentials
// (RFC 7617, RFC 9110 §11.7.2) because git cannot send any other kind from
// its configuration. Everything after that is ServeHTTP.
func (p *Proxy) RunConnectHandler(id identity.Identity, runToken string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// BasicAuth reads Authorization; the syntax is the same.
		probe := http.Request{Header: http.Header{
			"Authorization": r.Header.Values("Proxy-Authorization"),
		}}
		user, password, ok := probe.BasicAuth()
		if !ok || user != RunUser || !sameToken(password, runToken) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="laissez"`)
			p.deny(w, audit.Event{Method: r.Method}, http.StatusProxyAuthRequired,
				"no valid run token")
			return
		}
		r.Header.Del("Proxy-Authorization")
		ctx := context.WithValue(r.Context(), peerKey{}, peerResult{identity: id})
		p.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RunAPIHandler serves GitHub API requests that gh sends in plain HTTP over
// a Unix socket (its http_unix_socket setting). gh sends the run token as
// its GitHub token; it is checked here and replaced by a minted one.
func (p *Proxy) RunAPIHandler(id identity.Identity, runToken string) http.Handler {
	dest := p.opts.Policy.GitHubAPI()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		known := strings.EqualFold(scheme, "token") || strings.EqualFold(scheme, "Bearer")
		if !known || !sameToken(token, runToken) {
			p.deny(w, audit.Event{Method: r.Method, Destination: dest.String()},
				http.StatusUnauthorized, "no valid run token")
			return
		}
		// The token is laissez's to revoke, not the command's.
		if strings.EqualFold(path.Clean(r.URL.Path), "/installation/token") {
			p.deny(w, audit.Event{Method: r.Method, Destination: dest.String()},
				http.StatusForbidden, "token revocation is not brokered")
			return
		}
		route := p.opts.Policy.Route(id.ID, dest)
		if route.Kind != policy.KindGitHubAPI {
			p.deny(w, audit.Event{Method: r.Method, Destination: dest.String()},
				http.StatusForbidden, "destination not in policy")
			return
		}
		p.interceptHandler(session{identity: id, dest: dest, route: route}).ServeHTTP(w, r)
	})
}

// sameToken compares in constant time. An empty want never matches.
func sameToken(got, want string) bool {
	g, w := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(want))
	return want != "" && subtle.ConstantTimeCompare(g[:], w[:]) == 1
}
