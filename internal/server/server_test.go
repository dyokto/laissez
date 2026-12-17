package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/aws"
	"github.com/dyokto/laissez/internal/config"
	"github.com/dyokto/laissez/internal/testpki"
)

// fakeUpstream plays api.github.com, github.com, pypi.org and STS. It
// echoes the Authorization header it received so tests can see exactly
// what laissez sent.
type fakeUpstream struct {
	mu          sync.Mutex
	mintBodies  []map[string]any
	stsForms    []url.Values
	grantExtra  bool
	server      *httptest.Server
	requestSeen []string
}

func (f *fakeUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requestSeen = append(f.requestSeen, r.Host+r.URL.Path)
	f.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/access_tokens"):
		f.mint(w, r)
	case strings.HasPrefix(r.Host, "sts."):
		f.sts(w, r)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"host":          r.Host,
			"path":          r.URL.RequestURI(),
			"authorization": r.Header.Get("Authorization"),
		})
	}
}

func (f *fakeUpstream) mint(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	f.mintBodies = append(f.mintBodies, body)
	extra := f.grantExtra
	f.mu.Unlock()
	permissions := body["permissions"]
	if extra {
		permissions = map[string]string{"contents": "write"}
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"token":       "ghs_minted_" + r.URL.Path[len("/app/installations/"):][:2],
		"expires_at":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"permissions": permissions,
	})
}

func (f *fakeUpstream) sts(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	f.mu.Lock()
	f.stsForms = append(f.stsForms, form)
	f.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDROOT/") {
		http.Error(w, "unsigned", http.StatusForbidden)
		return
	}
	fmt.Fprintf(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials>
<AccessKeyId>ASIATEMP</AccessKeyId><SecretAccessKey>temp-secret</SecretAccessKey>
<SessionToken>session-token</SessionToken><Expiration>%s</Expiration>
</Credentials></AssumeRoleResult></AssumeRoleResponse>`,
		time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339))
}

type harness struct {
	t        *testing.T
	dir      string
	trustCA  *testpki.CA // example.org X509-SVID issuer
	signer   *testpki.JWTSigner
	proxyCA  *testpki.CA // issues laissez's own listener certificate and upstream certs
	upstream *fakeUpstream
	running  *Running
	audit    *syncBuffer
	agentCAs *x509.CertPool // what an agent trusts: proxy CA + laissez CA + upstream CA
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

type harnessOptions struct {
	// badUpstreamForAPI resolves api.github.com to a server whose
	// certificate the agent-facing upstream roots do not trust.
	badUpstreamForAPI bool
	// unixSocket, if set, adds a Unix socket listener that maps the
	// current uid to the coder agent.
	unixSocket string
	// reload is passed as Environment.Reload.
	reload chan os.Signal
	// pdp, if set, is configured as laissez's [pdp].
	pdp *fakePDP
}

func newHarness(t *testing.T, opts harnessOptions) *harness {
	t.Helper()
	h := &harness{t: t, dir: t.TempDir(), audit: &syncBuffer{}}
	h.trustCA = testpki.NewCA(t, "example.org")
	h.signer = testpki.NewJWTSigner(t, "k1")
	h.proxyCA = testpki.NewCA(t, "test roots")
	h.upstream = &fakeUpstream{}
	srv := httptest.NewUnstartedServer(h.upstream)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{h.proxyCA.IssueServer(t,
		"api.github.com", "github.com", "pypi.org", "ghapi.internal",
		"sts.us-east-1.amazonaws.com")}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	h.upstream.server = srv
	upstreamAddr := srv.Listener.Addr().String()
	apiAddr := upstreamAddr
	if opts.badUpstreamForAPI {
		bad := httptest.NewTLSServer(h.upstream) // self-signed by httptest, not trusted
		t.Cleanup(bad.Close)
		apiAddr = bad.Listener.Addr().String()
	}
	h.writeFiles()
	cfgText := h.configText(upstreamAddr, apiAddr)
	if opts.unixSocket != "" {
		cfgText = strings.Replace(cfgText, "[ca]", fmt.Sprintf(
			"unix_socket = %q\n\n[[local_identity]]\nuid = %d\nspiffe_id = %q\n\n[ca]",
			opts.unixSocket, os.Getuid(), "spiffe://example.org/agent/coder"), 1)
	}
	if opts.pdp != nil {
		cfgText += opts.pdp.start(h)
	}
	writeFile(t, filepath.Join(h.dir, "laissez.toml"), []byte(cfgText))
	cfg, err := config.Load(filepath.Join(h.dir, "laissez.toml"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, Environment{
		AWS: aws.Credentials{AccessKeyID: "AKIDROOT", SecretAccessKey: "root-secret"},
		Now: time.Now, Log: slog.New(slog.DiscardHandler), AuditWriter: h.audit,
		Reload: opts.reload,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.running, err = s.Start(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = h.running.Wait() })
	h.agentCAs = h.proxyCA.Pool()
	laissezCA, err := os.ReadFile(filepath.Join(h.dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	h.agentCAs.AppendCertsFromPEM(laissezCA)
	return h
}

func (h *harness) writeFiles() {
	t := h.t
	writeFile(t, filepath.Join(h.dir, "bundle.pem"), h.trustCA.PEM())
	writeFile(t, filepath.Join(h.dir, "bundle.jwks"), h.signer.JWKS(t))
	writeFile(t, filepath.Join(h.dir, "upstream-ca.pem"), h.proxyCA.PEM())
	listener := h.proxyCA.IssueServer(t, "127.0.0.1")
	writeFile(t, filepath.Join(h.dir, "proxy.pem"), testpki.CertPEM(listener))
	writeFile(t, filepath.Join(h.dir, "proxy-key.pem"), testpki.KeyPEM(t, listener))
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(h.dir, "app.pem"), pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey)}))
}

func (h *harness) configText(upstreamAddr, apiAddr string) string {
	return fmt.Sprintf(`
[proxy]
listen = "127.0.0.1:0"
tls_cert_file = "proxy.pem"
tls_key_file = "proxy-key.pem"

[ca]
cert_file = "ca.pem"

[audit]
file = "-"

[upstream]
ca_file = "upstream-ca.pem"
resolve = [
  { host = "api.github.com:443", address = %[2]q },
  { host = "github.com:443", address = %[1]q },
  { host = "ghapi.internal:443", address = %[1]q },
  { host = "pypi.org:443", address = %[1]q },
  { host = "sts.us-east-1.amazonaws.com:443", address = %[1]q },
]

[jwt_svid]
audience = "laissez"

[[trust_domain]]
name = "example.org"
x509_bundle_file = "bundle.pem"
jwt_bundle_file = "bundle.jwks"

[github]
app_id = "12345"
private_key_file = "app.pem"
api_base_url = "https://ghapi.internal"

[aws]
region = "us-east-1"
credentials_listen = "127.0.0.1:0"

[[agent]]
spiffe_id = "spiffe://example.org/agent/coder"
allow_hosts = ["pypi.org"]
  [agent.github]
  installation_id = 42
  repositories = ["laissez"]
  permissions = { contents = "read" }
  [agent.aws]
  role_arn = "arn:aws:iam::123456789012:role/coder"
  session_policy = '''
{"Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}'''

[[agent]]
spiffe_id = "spiffe://example.org/agent/writer"
  [agent.github]
  installation_id = 77
  repositories = ["docs", "site"]
  permissions = { contents = "write", pull_requests = "write" }
  [agent.aws]
  role_arn = "arn:aws:iam::123456789012:role/writer"
  session_policy = '{"Version":"2012-10-17","Statement":[]}'
  auth = "token-file"
  token_file = "writer.token"

[[agent]]
spiffe_id = "spiffe://example.org/agent/reader"
allow_hosts = ["pypi.org"]
`, upstreamAddr, apiAddr)
}

// client returns an HTTP client that uses laissez as its HTTPS proxy.
func (h *harness) client(cert *tls.Certificate, jwt string) *http.Client {
	tlsConfig := &tls.Config{RootCAs: h.agentCAs, MinVersion: tls.VersionTLS12}
	if cert != nil {
		tlsConfig.Certificates = []tls.Certificate{*cert}
	}
	proxyURL := &url.URL{Scheme: "https", Host: h.running.ProxyAddr}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: tlsConfig}
	if jwt != "" {
		transport.ProxyConnectHeader = http.Header{"Proxy-Authorization": {"Bearer " + jwt}}
	}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}

func (h *harness) svid(id string) *tls.Certificate {
	c := h.trustCA.IssueSVID(h.t, id, testpki.SVIDOptions{})
	return &c
}

// connect sends a raw CONNECT and returns the status code, or 0 if the
// TLS handshake with the proxy failed.
func (h *harness) connect(cert *tls.Certificate, target string, header string) int {
	h.t.Helper()
	cfg := &tls.Config{RootCAs: h.agentCAs, MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	conn, err := tls.Dial("tcp", h.running.ProxyAddr, cfg)
	if err != nil {
		return 0
	}
	defer conn.Close()
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n" + header + "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return 0
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		// TLS 1.3 reports a rejected client certificate on first read.
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func getJSON(t *testing.T, c *http.Client, req *http.Request) (int, map[string]string) {
	t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	var body map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func testpkiOptions() testpki.SVIDOptions { return testpki.SVIDOptions{} }
