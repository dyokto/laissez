package identity

import (
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/spiffeid"
	"github.com/dyokto/laissez/internal/testpki"
)

type fixture struct {
	verifier *Verifier
	caA      *testpki.CA
	caB      *testpki.CA
	signer   *testpki.JWTSigner
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	caA := testpki.NewCA(t, "a")
	caB := testpki.NewCA(t, "b")
	signer := testpki.NewJWTSigner(t, "k1")
	keys, err := ParseJWKS(signer.JWKS(t))
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier([]*TrustDomain{
		{Name: "a.example", X509Roots: caA.Pool(), JWTKeys: keys},
		{Name: "b.example", X509Roots: caB.Pool()},
	}, "laissez", time.Now)
	return fixture{verifier: v, caA: caA, caB: caB, signer: signer}
}

func TestX509SVID(t *testing.T) {
	f := newFixture(t)
	svid := f.caA.IssueSVID(t, "spiffe://a.example/agent", testpki.SVIDOptions{})
	id, err := f.verifier.VerifyX509SVID([]*x509.Certificate{svid.Leaf})
	if err != nil {
		t.Fatal(err)
	}
	if id.ID.String() != "spiffe://a.example/agent" || id.Method != MethodX509SVID {
		t.Fatalf("identity = %+v", id)
	}
	if !id.Valid(time.Now()) {
		t.Fatal("fresh identity not valid")
	}
}

func TestX509SVIDRejects(t *testing.T) {
	f := newFixture(t)
	cases := map[string]*x509.Certificate{
		// Signed by trust domain a's CA, claims trust domain b.
		"wrong trust domain": f.caA.IssueSVID(t, "spiffe://b.example/agent",
			testpki.SVIDOptions{}).Leaf,
		"unknown trust domain": f.caA.IssueSVID(t, "spiffe://c.example/agent",
			testpki.SVIDOptions{}).Leaf,
		"two URI SANs": f.caA.IssueSVID(t, "", testpki.SVIDOptions{
			URIs: []string{"spiffe://a.example/x", "spiffe://a.example/y"}}).Leaf,
		"not spiffe": f.caA.IssueSVID(t, "https://a.example/x", testpki.SVIDOptions{}).Leaf,
		"leaf is CA": f.caA.IssueSVID(t, "spiffe://a.example/agent",
			testpki.SVIDOptions{IsCA: true}).Leaf,
		"expired": f.caA.IssueSVID(t, "spiffe://a.example/agent",
			testpki.SVIDOptions{NotAfter: time.Now().Add(-time.Minute)}).Leaf,
		"untrusted CA": testpki.NewCA(t, "x").IssueSVID(t, "spiffe://a.example/agent",
			testpki.SVIDOptions{}).Leaf,
	}
	for name, cert := range cases {
		_, err := f.verifier.VerifyX509SVID([]*x509.Certificate{cert})
		if !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: err = %v, want ErrUnauthenticated", name, err)
		}
	}
	if _, err := f.verifier.VerifyX509SVID(nil); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("no certificate: err = %v", err)
	}
}

func TestJWTSVID(t *testing.T) {
	f := newFixture(t)
	token := f.signer.SVID(t, "spiffe://a.example/agent", "laissez", time.Minute)
	id, err := f.verifier.VerifyJWTSVID(token)
	if err != nil {
		t.Fatal(err)
	}
	if id.ID.String() != "spiffe://a.example/agent" || id.Method != MethodJWTSVID {
		t.Fatalf("identity = %+v", id)
	}
	if !id.Valid(time.Now()) || id.Valid(time.Now().Add(2*time.Minute)) {
		t.Fatal("JWT-SVID identity validity window wrong")
	}
}

func TestJWTSVIDRejects(t *testing.T) {
	f := newFixture(t)
	other := testpki.NewJWTSigner(t, "k1")
	now := time.Now()
	claims := func(sub string, aud any, exp any) map[string]any {
		c := map[string]any{"sub": sub, "aud": aud}
		if exp != nil {
			c["exp"] = exp
		}
		return c
	}
	soon := now.Add(time.Minute).Unix()
	good := claims("spiffe://a.example/agent", "laissez", soon)
	cases := map[string]string{
		"expired": f.signer.Sign(t, claims("spiffe://a.example/agent", "laissez",
			now.Add(-time.Second).Unix()), nil),
		"no exp":    f.signer.Sign(t, claims("spiffe://a.example/agent", "laissez", nil), nil),
		"wrong aud": f.signer.Sign(t, claims("spiffe://a.example/agent", "other", soon), nil),
		"aud list miss": f.signer.Sign(t,
			claims("spiffe://a.example/agent", []string{"x", "y"}, soon), nil),
		"bad sub": f.signer.Sign(t, claims("agent", "laissez", soon), nil),
		// Trust domain b has no JWT keys: a key from a must not vouch for b.
		"wrong trust domain": f.signer.Sign(t, claims("spiffe://b.example/agent", "laissez",
			now.Add(time.Minute).Unix()), nil),
		"other key":   other.Sign(t, good, nil),
		"alg none":    f.signer.Sign(t, good, map[string]any{"alg": "none"}),
		"alg HS256":   f.signer.Sign(t, good, map[string]any{"alg": "HS256"}),
		"alg RS256":   f.signer.Sign(t, good, map[string]any{"alg": "RS256"}),
		"no kid":      f.signer.Sign(t, good, map[string]any{"kid": nil}),
		"unknown kid": f.signer.Sign(t, good, map[string]any{"kid": "k2"}),
		"bad typ":     f.signer.Sign(t, good, map[string]any{"typ": "at+jwt"}),
		"crit":        f.signer.Sign(t, good, map[string]any{"crit": []string{"x"}}),
		"not yet": f.signer.Sign(t, map[string]any{"sub": "spiffe://a.example/agent",
			"aud": "laissez", "exp": now.Add(time.Hour).Unix(),
			"nbf": now.Add(time.Minute).Unix()}, nil),
		"garbage":  "a.b.c",
		"two part": "a.b",
	}
	for name, token := range cases {
		if _, err := f.verifier.VerifyJWTSVID(token); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: err = %v, want ErrUnauthenticated", name, err)
		}
	}
}

func TestParseJWKSRejects(t *testing.T) {
	for name, data := range map[string]string{
		"empty":     `{"keys":[]}`,
		"not json":  `nope`,
		"no kid":    `{"keys":[{"kty":"EC","crv":"P-256","x":"","y":""}]}`,
		"bad use":   `{"keys":[{"kty":"EC","kid":"a","use":"enc"}]}`,
		"bad point": `{"keys":[{"kty":"EC","kid":"a","crv":"P-256","x":"AAAA","y":"AAAA"}]}`,
		"oct":       `{"keys":[{"kty":"oct","kid":"a","k":"AAAA"}]}`,
		"small rsa": `{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}`,
	} {
		if _, err := ParseJWKS([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadBundles(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.NewCA(t, "a")
	signer := testpki.NewJWTSigner(t, "k")
	pemPath := filepath.Join(dir, "a.pem")
	jwksPath := filepath.Join(dir, "a.jwks")
	emptyPath := filepath.Join(dir, "empty.jwks")
	if err := os.WriteFile(pemPath, ca.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jwksPath, signer.JWKS(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emptyPath, []byte(`{"keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(nil, "laissez", time.Now)
	_, err := LoadBundles(v, []BundleFiles{
		{TrustDomain: "a.example", X509File: pemPath, JWTFile: jwksPath},
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	td := v.trustDomain("a.example")
	if td == nil || td.X509Roots == nil || len(td.JWTKeys) != 1 {
		t.Fatalf("trust domain = %+v", td)
	}
	for name, files := range map[string]BundleFiles{
		"JWKS as PEM":     {TrustDomain: "a.example", X509File: jwksPath},
		"PEM as JWKS":     {TrustDomain: "a.example", JWTFile: pemPath},
		"no JWT-SVID key": {TrustDomain: "a.example", JWTFile: emptyPath},
		"missing file":    {TrustDomain: "a.example", JWTFile: filepath.Join(dir, "nope")},
	} {
		v := NewVerifier(nil, "laissez", time.Now)
		_, err := LoadBundles(v, []BundleFiles{files}, slog.New(slog.DiscardHandler))
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := LoadX509Roots(pemPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadX509Roots(jwksPath); err == nil {
		t.Fatal("JWKS accepted as a PEM bundle")
	}
}

func TestLocalMapper(t *testing.T) {
	agent, _ := spiffeid.Parse("spiffe://a.example/agent")
	tool, _ := spiffeid.Parse("spiffe://a.example/tool")
	m := NewLocalMapper([]LocalIdentity{
		{UID: 501, ID: agent},
		{UID: 501, Exe: "/usr/bin/tool", ID: tool},
	})
	cases := []struct {
		cred PeerCredential
		want string
	}{
		{PeerCredential{UID: 501, Exe: "/usr/bin/other"}, agent.String()},
		{PeerCredential{UID: 501, Exe: "/usr/bin/tool"}, tool.String()},
		{PeerCredential{UID: 501}, agent.String()},
	}
	for _, c := range cases {
		id, err := m.lookup(c.cred)
		if err != nil || id.ID.String() != c.want {
			t.Errorf("lookup(%+v) = %v, %v", c.cred, id.ID, err)
		}
	}
	if _, err := m.lookup(PeerCredential{UID: 0}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unknown uid: %v", err)
	}
	if _, err := m.Resolve(&net.TCPConn{}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("TCP conn: %v", err)
	}
}

func TestPeerCredentialOverSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "lz")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if errors.Is(err, os.ErrPermission) {
		// Some sandboxes forbid binding Unix sockets.
		t.Skipf("cannot bind a Unix socket here: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("unix", ln.Addr().String())
		if err == nil {
			defer c.Close()
			time.Sleep(100 * time.Millisecond)
		}
	}()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cred, err := readPeerCredential(conn.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	if cred.UID != uint32(os.Getuid()) {
		t.Fatalf("uid = %d, want %d", cred.UID, os.Getuid())
	}
	if cred.Exe == "" {
		t.Log("executable path not available on this platform")
	}
}
