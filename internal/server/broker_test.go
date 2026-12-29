package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/testpki"
)

const coder = "spiffe://example.org/agent/coder"

func TestGitHubAPIInjectsMintedTokenAndStripsAgentAuthorization(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	c := h.client(h.svid(coder), "")
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/dyokto/laissez", nil)
	req.Header.Set("Authorization", "token agent-own-secret")
	status, body := getJSON(t, c, req)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if body["authorization"] != "Bearer ghs_minted_42" {
		t.Fatalf("upstream saw Authorization %q", body["authorization"])
	}
	if body["host"] != "api.github.com" {
		t.Fatalf("upstream saw Host %q", body["host"])
	}
	log := h.audit.String()
	if strings.Contains(log, "ghs_minted") || strings.Contains(log, "agent-own-secret") {
		t.Fatal("secret in audit log")
	}
	if !strings.Contains(log, `"credential_kind":"github-installation-token"`) {
		t.Fatalf("no mint record in audit log:\n%s", log)
	}
}

func TestScopeNarrowingPerAgent(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	for _, id := range []string{coder, "spiffe://example.org/agent/writer"} {
		req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
		if status, _ := getJSON(t, h.client(h.svid(id), ""), req); status != http.StatusOK {
			t.Fatalf("%s: status %d", id, status)
		}
	}
	h.upstream.mu.Lock()
	defer h.upstream.mu.Unlock()
	if len(h.upstream.mintBodies) != 2 {
		t.Fatalf("minted %d tokens, want 2", len(h.upstream.mintBodies))
	}
	coderBody, _ := json.Marshal(h.upstream.mintBodies[0])
	want := `{"permissions":{"contents":"read"},"repositories":["laissez"]}`
	if string(coderBody) != want {
		t.Fatalf("coder mint request %s, want %s", coderBody, want)
	}
	writerBody, _ := json.Marshal(h.upstream.mintBodies[1])
	want = `{"permissions":{"contents":"write","pull_requests":"write"},` +
		`"repositories":["docs","site"]}`
	if string(writerBody) != want {
		t.Fatalf("writer mint request %s, want %s", writerBody, want)
	}
}

func TestBroaderGrantIsRefused(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	h.upstream.grantExtra = true
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	status, body := getJSON(t, h.client(h.svid(coder), ""), req)
	if status != http.StatusBadGateway {
		t.Fatalf("status %d, body %v", status, body)
	}
}

func TestGitSmartHTTPWithJWTSVID(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	jwt := h.signer.SVID(t, coder, "laissez", time.Minute)
	c := h.client(nil, jwt)
	req, _ := http.NewRequest(http.MethodGet,
		"https://github.com/dyokto/laissez.git/info/refs?service=git-upload-pack", nil)
	status, body := getJSON(t, c, req)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	// base64("x-access-token:ghs_minted_42")
	if body["authorization"] != "Basic eC1hY2Nlc3MtdG9rZW46Z2hzX21pbnRlZF80Mg==" {
		t.Fatalf("upstream saw Authorization %q", body["authorization"])
	}
	req, _ = http.NewRequest(http.MethodGet, "https://github.com/settings/tokens", nil)
	if status, _ := getJSON(t, c, req); status != http.StatusForbidden {
		t.Fatalf("non-git path on git host: status %d, want 403", status)
	}
}

func TestTunnelPassesThroughWithoutCredential(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	h.agentCAs = h.proxyCA.Pool() // pypi.org presents its real (fake-root) certificate
	req, _ := http.NewRequest(http.MethodGet, "https://pypi.org/simple/", nil)
	req.Header.Set("Authorization", "Basic agent-own")
	status, body := getJSON(t, h.client(h.svid("spiffe://example.org/agent/reader"), ""), req)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	// A tunnel is opaque: laissez neither adds nor removes anything.
	if body["authorization"] != "Basic agent-own" {
		t.Fatalf("tunnel altered Authorization: %q", body["authorization"])
	}
}

// A tunnel ends when the identity that opened it expires, even while it is
// carrying traffic.
func TestTunnelClosesWhenIdentityExpires(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	jwt := h.signer.SVID(t, "spiffe://example.org/agent/reader", "laissez", 2*time.Second)
	conn, err := tls.Dial("tcp", h.running.ProxyAddr,
		&tls.Config{RootCAs: h.agentCAs, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	connect := "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n" +
		"Proxy-Authorization: Bearer " + jwt + "\r\n\r\n"
	if _, err := conn.Write([]byte(connect)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status %d", resp.StatusCode)
	}
	inner := tls.Client(conn, &tls.Config{ServerName: "pypi.org",
		RootCAs: h.proxyCA.Pool(), MinVersion: tls.VersionTLS12})
	reader := bufio.NewReader(inner)
	served := 0
	var closed error
	deadline := time.Now().Add(6 * time.Second)
	for closed == nil && time.Now().Before(deadline) {
		_ = inner.SetDeadline(time.Now().Add(3 * time.Second))
		req, _ := http.NewRequest(http.MethodGet, "https://pypi.org/simple/", nil)
		if closed = req.Write(inner); closed != nil {
			break
		}
		resp, err := http.ReadResponse(reader, req)
		if closed = err; closed != nil {
			break
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		served++
		time.Sleep(100 * time.Millisecond)
	}
	var timeout net.Error
	if closed == nil || (errors.As(closed, &timeout) && timeout.Timeout()) {
		t.Fatalf("tunnel outlived the identity: %v", closed)
	}
	if served == 0 {
		t.Fatal("tunnel carried no traffic before expiry")
	}
}

// An intercepted connection ends when the identity that opened it expires,
// not at the idle timeout, even if the agent keeps it alive.
func TestInterceptClosesWhenIdentityExpires(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	jwt := h.signer.SVID(t, coder, "laissez", 2*time.Second)
	conn, err := tls.Dial("tcp", h.running.ProxyAddr,
		&tls.Config{RootCAs: h.agentCAs, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	connect := "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n" +
		"Proxy-Authorization: Bearer " + jwt + "\r\n\r\n"
	if _, err := conn.Write([]byte(connect)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status %d", resp.StatusCode)
	}
	inner := tls.Client(conn, &tls.Config{ServerName: "api.github.com",
		RootCAs: h.agentCAs, MinVersion: tls.VersionTLS12})
	reader := bufio.NewReader(inner)
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	if err := req.Write(inner); err != nil {
		t.Fatal(err)
	}
	resp, err = http.ReadResponse(reader, req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("request before expiry: status %d", resp.StatusCode)
	}
	// Leave the connection idle past the expiry. The idle timeout is far
	// longer, so only the expiry can close it within the deadline.
	_ = inner.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = reader.ReadByte()
	var timeout net.Error
	if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
		t.Fatalf("intercepted connection outlived the identity: %v", err)
	}
}

// "x:/path" is a valid request target to net/http, but its path is not in
// URL.Path, so it must not be forwarded: the path rules and the audit log
// would not see it.
func TestInterceptRefusesTargetWithoutPath(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	for _, target := range []string{
		"x:https://api.github.com/user", "x:user", "https:user", "https://api.github.com",
	} {
		conn, err := tls.Dial("tcp", h.running.ProxyAddr, &tls.Config{RootCAs: h.agentCAs,
			Certificates: []tls.Certificate{*h.svid(coder)}, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		connect := "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n"
		if _, err := conn.Write([]byte(connect)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		inner := tls.Client(conn, &tls.Config{ServerName: "api.github.com",
			RootCAs: h.agentCAs, MinVersion: tls.VersionTLS12})
		request := "OPTIONS " + target + " HTTP/1.1\r\nHost: api.github.com\r\n\r\n"
		if _, err := inner.Write([]byte(request)); err != nil {
			t.Fatal(err)
		}
		resp, err = http.ReadResponse(bufio.NewReader(inner), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", target, resp.StatusCode)
		}
	}
	h.upstream.mu.Lock()
	defer h.upstream.mu.Unlock()
	for _, seen := range h.upstream.requestSeen {
		if strings.HasPrefix(seen, "api.github.com") {
			t.Errorf("reached GitHub: %s", seen)
		}
	}
}

func TestConnectDenials(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	other := h.signer.SVID(t, "spiffe://other.org/agent/coder", "laissez", time.Minute)
	expired := h.signer.Sign(t, map[string]any{
		"sub": coder, "aud": "laissez", "exp": time.Now().Add(-time.Second).Unix(),
	}, nil)
	wrongAudience := h.signer.SVID(t, coder, "someone-else", time.Minute)
	bearer := func(tok string) string { return "Proxy-Authorization: Bearer " + tok + "\r\n" }
	cases := []struct {
		name   string
		cert   string
		header string
		target string
		want   int
	}{
		{"unknown host", coder, "", "evil.example:443", http.StatusForbidden},
		{"allowed host wrong port", coder, "", "pypi.org:8443", http.StatusForbidden},
		{"no identity", "", "", "api.github.com:443", http.StatusProxyAuthRequired},
		{"spiffe id not in policy", "spiffe://example.org/agent/stranger", "",
			"pypi.org:443", http.StatusForbidden},
		{"agent without github scope", "spiffe://example.org/agent/reader", "",
			"api.github.com:443", http.StatusForbidden},
		{"jwt wrong trust domain", "", bearer(other), "pypi.org:443",
			http.StatusProxyAuthRequired},
		{"jwt expired", "", bearer(expired), "pypi.org:443", http.StatusProxyAuthRequired},
		{"jwt wrong audience", "", bearer(wrongAudience), "pypi.org:443",
			http.StatusProxyAuthRequired},
		{"basic proxy auth", "", "Proxy-Authorization: Basic YTpi\r\n", "pypi.org:443",
			http.StatusProxyAuthRequired},
		{"conflicting identities", "spiffe://example.org/agent/reader",
			bearer(h.signer.SVID(t, coder, "laissez", time.Minute)), "pypi.org:443",
			http.StatusProxyAuthRequired},
		{"malformed target", coder, "", "pypi.org", http.StatusBadRequest},
		{"ip literal target", coder, "", "127.0.0.1:443", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var cert *tls.Certificate
			if c.cert != "" {
				cert = h.svid(c.cert)
			}
			if got := h.connect(cert, c.target, c.header); got != c.want {
				t.Fatalf("CONNECT %s = %d, want %d", c.target, got, c.want)
			}
		})
	}
	if !strings.Contains(h.audit.String(), `"reason":"destination not in policy"`) {
		t.Fatal("deny not audited")
	}
}

func TestWrongTrustDomainCertificateFailsHandshake(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	// Issued by example.org's CA but naming another trust domain.
	cert := h.trustCA.IssueSVID(t, "spiffe://other.org/agent/coder", testpkiOptions())
	if got := h.connect(&cert, "pypi.org:443", ""); got != 0 {
		t.Fatalf("wrong-trust-domain SVID got status %d, want handshake failure", got)
	}
}

func TestTrustBundleReloadedOnSignal(t *testing.T) {
	reload := make(chan os.Signal)
	h := newHarness(t, harnessOptions{reload: reload})
	rotated := testpki.NewCA(t, "example.org rotated")
	newSVID := rotated.IssueSVID(t, coder, testpkiOptions())
	oldSVID := h.svid(coder)
	if got := h.connect(&newSVID, "pypi.org:443", ""); got != 0 {
		t.Fatalf("SVID from the rotated CA before reload: status %d, want handshake failure", got)
	}
	writeFile(t, filepath.Join(h.dir, "bundle.pem"), rotated.PEM())
	reload <- os.Interrupt
	// Run takes the second signal only after the first refresh is done.
	reload <- os.Interrupt
	if got := h.connect(&newSVID, "pypi.org:443", ""); got != http.StatusOK {
		t.Fatalf("SVID from the rotated CA after reload: status %d, want 200", got)
	}
	if got := h.connect(oldSVID, "pypi.org:443", ""); got != 0 {
		t.Fatalf("SVID from the replaced CA after reload: status %d, want handshake failure", got)
	}
}

func TestPlainHTTPIsRefused(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	req, _ := http.NewRequest(http.MethodGet, "http://pypi.org/simple/", nil)
	resp, err := h.client(h.svid(coder), "").Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestUpstreamTLSFailureIsAnErrorNotPlaintext(t *testing.T) {
	h := newHarness(t, harnessOptions{badUpstreamForAPI: true})
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	status, _ := getJSON(t, h.client(h.svid(coder), ""), req)
	if status != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", status)
	}
	h.upstream.mu.Lock()
	defer h.upstream.mu.Unlock()
	for _, seen := range h.upstream.requestSeen {
		if strings.HasPrefix(seen, "api.github.com") {
			t.Fatalf("request reached the untrusted upstream: %s", seen)
		}
	}
	if !strings.Contains(h.audit.String(), `"decision":"error"`) {
		t.Fatal("upstream failure not audited as error")
	}
}

func TestAWSContainerCredentials(t *testing.T) {
	h := newHarness(t, harnessOptions{})
	get := func(authorization string) (int, map[string]string) {
		req, _ := http.NewRequest(http.MethodGet, h.running.CredentialsURL, nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		return getJSON(t, http.DefaultClient, req)
	}
	jwt := h.signer.SVID(t, coder, "laissez", time.Minute)
	status, body := get(jwt)
	if status != http.StatusOK || body["Token"] != "session-token" {
		t.Fatalf("jwt-svid: status %d body %v", status, body)
	}
	token, err := os.ReadFile(filepath.Join(h.dir, "writer.token"))
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := get(string(token)); status != http.StatusOK {
		t.Fatalf("token-file: status %d", status)
	}
	for name, auth := range map[string]string{
		"none": "", "wrong token": strings.Repeat("0", 64),
		"reader has no aws": h.signer.SVID(t, "spiffe://example.org/agent/reader", "laissez",
			time.Minute),
	} {
		if status, _ := get(auth); status == http.StatusOK {
			t.Fatalf("%s: got credentials", name)
		}
	}
	h.upstream.mu.Lock()
	defer h.upstream.mu.Unlock()
	form := h.upstream.stsForms[0]
	if form.Get("SourceIdentity") != "example.org@agent@coder" {
		t.Fatalf("SourceIdentity = %q", form.Get("SourceIdentity"))
	}
	if form.Get("DurationSeconds") != "900" {
		t.Fatalf("DurationSeconds = %q", form.Get("DurationSeconds"))
	}
	if !strings.Contains(form.Get("Policy"), "s3:GetObject") {
		t.Fatalf("AssumeRole form %v", form)
	}
	if strings.Contains(h.audit.String(), "temp-secret") {
		t.Fatal("AWS secret in audit log")
	}
}

func TestUnixSocketPeerCredentials(t *testing.T) {
	dir, err := os.MkdirTemp("", "lz")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "proxy.sock")
	probe, err := net.Listen("unix", filepath.Join(dir, "probe"))
	if errors.Is(err, os.ErrPermission) {
		t.Skipf("cannot bind a Unix socket here: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	probe.Close()
	h := newHarness(t, harnessOptions{unixSocket: socket})
	transport := &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "laissez.sock"}),
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		TLSClientConfig: &tls.Config{RootCAs: h.agentCAs, MinVersion: tls.VersionTLS12},
	}
	c := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	status, body := getJSON(t, c, req)
	if status != http.StatusOK || body["authorization"] != "Bearer ghs_minted_42" {
		t.Fatalf("status %d, upstream saw %q", status, body["authorization"])
	}
	if !strings.Contains(h.audit.String(), `"identity_method":"peercred"`) {
		t.Fatal("peer credential identity not audited")
	}
	req, _ = http.NewRequest(http.MethodGet, "https://evil.example/", nil)
	resp, err := c.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("unknown host allowed over the Unix socket")
	}
}
