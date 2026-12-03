package proxy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/destination"
	"github.com/dyokto/laissez/internal/identity"
)

func TestBearerToken(t *testing.T) {
	if tok, err := bearerToken("bearer abc"); err != nil || tok != "abc" {
		t.Fatalf("bearerToken = %q, %v", tok, err)
	}
	for _, h := range []string{"Basic abc", "Bearer", "Bearer  ", "abc"} {
		if _, err := bearerToken(h); err == nil {
			t.Errorf("bearerToken(%q) accepted", h)
		}
	}
}

func TestHostMatches(t *testing.T) {
	d := destination.Destination{Host: "api.github.com", Port: 443}
	for host, want := range map[string]bool{
		"api.github.com": true, "API.GitHub.com:443": true, "api.github.com:8443": false,
		"github.com": false, "api.github.com.evil": false, "": false,
	} {
		if got := hostMatches(host, d); got != want {
			t.Errorf("hostMatches(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestBrokeredMethod(t *testing.T) {
	for _, m := range []string{http.MethodConnect, http.MethodTrace, "PROPFIND", ""} {
		if brokeredMethod(m) {
			t.Errorf("%q brokered", m)
		}
	}
	if !brokeredMethod(http.MethodPost) {
		t.Error("POST not brokered")
	}
}

func TestRewriteWithoutInjectionCannotSend(t *testing.T) {
	in := httptest.NewRequest(http.MethodGet, "/x", nil)
	in.Header.Set("Authorization", "agent")
	out := in.Clone(in.Context())
	out.URL = &url.URL{Path: "/x"}
	rewrite(&httputil.ProxyRequest{In: in, Out: out})
	if out.Header.Get("Authorization") != "" {
		t.Fatal("agent Authorization survived rewrite")
	}
	if out.URL.Host != "" {
		t.Fatal("request without injection has a destination")
	}
}

func TestEarliestExpiry(t *testing.T) {
	now := time.Now()
	ids := []identity.Identity{
		{Method: identity.MethodPeerCred},
		{Method: identity.MethodJWTSVID, Expires: now.Add(time.Minute)},
		{Method: identity.MethodX509SVID, Expires: now.Add(time.Hour)},
	}
	if got := earliestExpiry(ids); got.Method != identity.MethodJWTSVID {
		t.Fatalf("earliestExpiry picked %s", got.Method)
	}
}

func TestSingleConnListener(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	l := newSingleConnListener(a)
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error)
	go func() {
		_, err := l.Accept()
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("second Accept returned (%v) while the connection is open", err)
	case <-time.After(20 * time.Millisecond):
	}
	conn.Close()
	if err := <-done; err == nil {
		t.Fatal("second Accept returned a connection")
	}
}
