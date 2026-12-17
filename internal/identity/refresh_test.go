package identity

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/testpki"
)

const agentID = "spiffe://a.example/agent"

// spiffeBundle returns signer's key as a SPIFFE bundle with the given
// spiffe_sequence and spiffe_refresh_hint; a negative value leaves the
// member out.
func spiffeBundle(t *testing.T, signer *testpki.JWTSigner, sequence, hint int) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(signer.JWKS(t), &doc); err != nil {
		t.Fatal(err)
	}
	if sequence >= 0 {
		doc["spiffe_sequence"] = sequence
	}
	if hint >= 0 {
		doc["spiffe_refresh_hint"] = hint
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type refreshFixture struct {
	verifier  *Verifier
	refresher *Refresher
	pemPath   string
	jwtPath   string
	log       *strings.Builder
}

func newRefreshFixture(t *testing.T, ca *testpki.CA, jwtBundle []byte) refreshFixture {
	t.Helper()
	dir := t.TempDir()
	f := refreshFixture{
		verifier: NewVerifier(nil, "laissez", time.Now),
		pemPath:  filepath.Join(dir, "bundle.pem"),
		jwtPath:  filepath.Join(dir, "bundle.json"),
		log:      &strings.Builder{},
	}
	f.write(t, f.pemPath, ca.PEM())
	f.write(t, f.jwtPath, jwtBundle)
	var err error
	f.refresher, err = LoadBundles(f.verifier, []BundleFiles{
		{TrustDomain: "a.example", X509File: f.pemPath, JWTFile: f.jwtPath},
	}, slog.New(slog.NewTextHandler(f.log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// write replaces path the way a bundle publisher should: a new file
// renamed over the old one.
func (f refreshFixture) write(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func (f refreshFixture) jwtOK(t *testing.T, signer *testpki.JWTSigner) bool {
	t.Helper()
	_, err := f.verifier.VerifyJWTSVID(signer.SVID(t, agentID, "laissez", time.Minute))
	if err != nil && !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unexpected error: %v", err)
	}
	return err == nil
}

func (f refreshFixture) x509OK(t *testing.T, ca *testpki.CA) bool {
	t.Helper()
	svid := ca.IssueSVID(t, agentID, testpki.SVIDOptions{})
	_, err := f.verifier.VerifyX509SVID([]*x509.Certificate{svid.Leaf})
	return err == nil
}

func TestRefreshPicksUpRotatedKeys(t *testing.T) {
	oldCA, newCA := testpki.NewCA(t, "old"), testpki.NewCA(t, "new")
	oldKey, newKey := testpki.NewJWTSigner(t, "k1"), testpki.NewJWTSigner(t, "k2")
	f := newRefreshFixture(t, oldCA, spiffeBundle(t, oldKey, 1, -1))
	if !f.jwtOK(t, oldKey) || f.jwtOK(t, newKey) || !f.x509OK(t, oldCA) || f.x509OK(t, newCA) {
		t.Fatal("initial bundle not in use")
	}

	f.write(t, f.pemPath, newCA.PEM())
	f.write(t, f.jwtPath, spiffeBundle(t, newKey, 2, -1))
	f.refresher.Refresh()

	if !f.jwtOK(t, newKey) || !f.x509OK(t, newCA) {
		t.Fatal("rotated keys refused after refresh")
	}
	// The old keys are no longer in the bundle, so they no longer vouch.
	if f.jwtOK(t, oldKey) || f.x509OK(t, oldCA) {
		t.Fatal("keys removed from the bundle still accepted")
	}
}

func TestRefreshKeepsBundleInUse(t *testing.T) {
	ca := testpki.NewCA(t, "a")
	key, other := testpki.NewJWTSigner(t, "k1"), testpki.NewJWTSigner(t, "k2")
	cases := map[string]func(f refreshFixture){
		"JWT bundle does not parse": func(f refreshFixture) {
			f.write(t, f.jwtPath, []byte(`{"keys":[`))
		},
		"JWT bundle has a malformed key": func(f refreshFixture) {
			f.write(t, f.jwtPath,
				[]byte(`{"keys":[{"kty":"EC","kid":"k2","crv":"P-256","x":"AA","y":"AA"}]}`))
		},
		"JWT bundle has no keys member": func(f refreshFixture) {
			f.write(t, f.jwtPath, []byte(`{"spiffe_sequence":9}`))
		},
		"JWT bundle file removed": func(f refreshFixture) {
			if err := os.Remove(f.jwtPath); err != nil {
				t.Fatal(err)
			}
		},
		"lower spiffe_sequence": func(f refreshFixture) {
			f.write(t, f.jwtPath, spiffeBundle(t, other, 4, -1))
		},
		"same spiffe_sequence, other keys": func(f refreshFixture) {
			f.write(t, f.jwtPath, spiffeBundle(t, other, 5, -1))
		},
		"spiffe_sequence dropped": func(f refreshFixture) {
			f.write(t, f.jwtPath, other.JWKS(t))
		},
		"X.509 bundle does not parse": func(f refreshFixture) {
			f.write(t, f.pemPath,
				[]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
		},
		"X.509 bundle empty": func(f refreshFixture) {
			f.write(t, f.pemPath, nil)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRefreshFixture(t, ca, spiffeBundle(t, key, 5, -1))
			change(f)
			f.refresher.Refresh()
			if !f.jwtOK(t, key) || !f.x509OK(t, ca) {
				t.Fatal("bundle in use was dropped")
			}
			if f.jwtOK(t, other) {
				t.Fatal("refused bundle was installed")
			}
			if !strings.Contains(f.log.String(), "keeping the one in use") {
				t.Fatalf("refusal not logged:\n%s", f.log)
			}
		})
	}
}

func TestRefreshReportsARefusedFileOnce(t *testing.T) {
	ca := testpki.NewCA(t, "a")
	f := newRefreshFixture(t, ca, spiffeBundle(t, testpki.NewJWTSigner(t, "k1"), 1, -1))
	f.write(t, f.jwtPath, []byte("nope"))
	f.refresher.Refresh()
	f.refresher.Refresh()
	if n := strings.Count(f.log.String(), "keeping the one in use"); n != 1 {
		t.Fatalf("refusal logged %d times, want 1:\n%s", n, f.log)
	}
}

// SPIFFE bundle §4.1.3: a bundle with an empty keys array revokes every key
// the trust domain published, so it is installed, not refused.
func TestRefreshInstallsEmptyBundleAsRevocation(t *testing.T) {
	ca := testpki.NewCA(t, "a")
	key := testpki.NewJWTSigner(t, "k1")
	f := newRefreshFixture(t, ca, spiffeBundle(t, key, 1, -1))
	f.write(t, f.jwtPath, []byte(`{"spiffe_sequence":2,"keys":[]}`))
	f.refresher.Refresh()
	if f.jwtOK(t, key) {
		t.Fatal("JWT-SVID accepted after the trust domain revoked its keys")
	}
	if !f.x509OK(t, ca) {
		t.Fatal("X.509 bundle lost with the JWT bundle")
	}
	if !strings.Contains(f.log.String(), "no JWT-SVID keys") {
		t.Fatalf("revocation not logged:\n%s", f.log)
	}
}

func TestRefreshWithoutSequence(t *testing.T) {
	ca := testpki.NewCA(t, "a")
	oldKey, newKey := testpki.NewJWTSigner(t, "k1"), testpki.NewJWTSigner(t, "k2")
	// A plain JWKS has no spiffe_sequence; any change that parses is taken.
	f := newRefreshFixture(t, ca, oldKey.JWKS(t))
	f.write(t, f.jwtPath, newKey.JWKS(t))
	f.refresher.Refresh()
	if !f.jwtOK(t, newKey) || f.jwtOK(t, oldKey) {
		t.Fatal("changed JWKS not installed")
	}
}

func TestRefreshInterval(t *testing.T) {
	ca := testpki.NewCA(t, "a")
	key := testpki.NewJWTSigner(t, "k1")
	for _, c := range []struct {
		hint int
		want time.Duration
	}{
		{-1, 5 * time.Minute},
		{0, 5 * time.Minute},
		{1, time.Second},
		{60, time.Minute},
		{2419200, 5 * time.Minute},
	} {
		f := newRefreshFixture(t, ca, spiffeBundle(t, key, 1, c.hint))
		if got := f.refresher.Interval(); got != c.want {
			t.Errorf("hint %d: interval %v, want %v", c.hint, got, c.want)
		}
	}
}

func TestRunRefreshesOnReload(t *testing.T) {
	ca := testpki.NewCA(t, "a")
	oldKey, newKey := testpki.NewJWTSigner(t, "k1"), testpki.NewJWTSigner(t, "k2")
	f := newRefreshFixture(t, ca, spiffeBundle(t, oldKey, 1, -1))
	reload := make(chan os.Signal)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		f.refresher.Run(ctx, reload)
		close(done)
	}()
	f.write(t, f.jwtPath, spiffeBundle(t, newKey, 2, -1))
	reload <- os.Interrupt
	// A second send returns only once the first refresh has finished.
	reload <- os.Interrupt
	if !f.jwtOK(t, newKey) {
		t.Fatal("reload did not refresh the bundle")
	}
	cancel()
	<-done
}

func TestRunRefreshesOnInterval(t *testing.T) {
	ca := testpki.NewCA(t, "a")
	oldKey, newKey := testpki.NewJWTSigner(t, "k1"), testpki.NewJWTSigner(t, "k2")
	f := newRefreshFixture(t, ca, spiffeBundle(t, oldKey, 1, 1))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.refresher.Run(ctx, nil)
	f.write(t, f.jwtPath, spiffeBundle(t, newKey, 2, 1))
	deadline := time.Now().Add(5 * time.Second)
	for !f.jwtOK(t, newKey) {
		if time.Now().After(deadline) {
			t.Fatal("bundle not refreshed within its one-second refresh hint")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestParseJWTBundle(t *testing.T) {
	signer := testpki.NewJWTSigner(t, "k1")
	var doc map[string]any
	if err := json.Unmarshal(spiffeBundle(t, signer, 7, 300), &doc); err != nil {
		t.Fatal(err)
	}
	// Keys laissez must skip (§4.2.1, §4.2.2), next to the one it uses.
	doc["keys"] = append(doc["keys"].([]any),
		map[string]any{"kty": "EC", "use": "x509-svid", "x5c": []string{"AAAA"}},
		map[string]any{"kty": "EC", "use": "wit-svid", "kid": "w"},
		map[string]any{"kty": "OKP", "use": "jwt-svid", "kid": "o", "crv": "Ed25519", "x": "AA"},
		map[string]any{"kty": "AKP", "use": "jwt-svid", "kid": "m", "alg": "ML-DSA-44"},
	)
	data, _ := json.Marshal(doc)
	bundle, err := ParseJWTBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Keys) != 1 || bundle.Keys["k1"] == nil {
		t.Fatalf("keys = %v", bundle.Keys)
	}
	if !bundle.HasSequence || bundle.Sequence != 7 || bundle.RefreshHint != 5*time.Minute {
		t.Fatalf("bundle = %+v", bundle)
	}
	empty, err := ParseJWTBundle([]byte(`{"keys":[]}`))
	if err != nil || len(empty.Keys) != 0 || empty.HasSequence || empty.RefreshHint != 0 {
		t.Fatalf("empty bundle = %+v, %v", empty, err)
	}
	for name, data := range map[string]string{
		"no keys member":    `{}`,
		"keys null":         `{"keys":null}`,
		"trailing data":     `{"keys":[]} {}`,
		"sequence string":   `{"keys":[],"spiffe_sequence":"1"}`,
		"sequence negative": `{"keys":[],"spiffe_sequence":-1}`,
		"sequence fraction": `{"keys":[],"spiffe_sequence":1.5}`,
		"sequence null":     `{"keys":[],"spiffe_sequence":null}`,
		"hint string":       `{"keys":[],"spiffe_refresh_hint":"300"}`,
		"hint exponent":     `{"keys":[],"spiffe_refresh_hint":3e2}`,
		"hint negative":     `{"keys":[],"spiffe_refresh_hint":-300}`,
	} {
		if _, err := ParseJWTBundle([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	huge, err := ParseJWTBundle([]byte(`{"keys":[],"spiffe_refresh_hint":18446744073709551615}`))
	if err != nil || huge.RefreshHint <= 0 {
		t.Fatalf("largest hint = %+v, %v", huge, err)
	}
}

func FuzzParseJWTBundle(f *testing.F) {
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`{"spiffe_sequence":3,"spiffe_refresh_hint":300,` +
		`"keys":[{"kty":"EC","use":"x509-svid"}]}`))
	f.Add(testpki.NewJWTSigner(f, "k1").JWKS(f))
	f.Fuzz(func(t *testing.T, data []byte) {
		bundle, err := ParseJWTBundle(data)
		if err != nil {
			return
		}
		if bundle.Keys == nil {
			t.Fatal("parsed bundle with a nil key map")
		}
		if len(bundle.Keys) > jwkCountMax {
			t.Fatalf("%d keys accepted", len(bundle.Keys))
		}
		if bundle.RefreshHint < 0 {
			t.Fatalf("negative refresh hint %v", bundle.RefreshHint)
		}
		for kid, key := range bundle.Keys {
			if kid == "" || key == nil {
				t.Fatalf("key %q = %v", kid, key)
			}
		}
	})
}
