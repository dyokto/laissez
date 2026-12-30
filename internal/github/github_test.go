package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/policy"
)

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestAppJWT(t *testing.T) {
	key := testKey(t)
	now := time.Unix(1_800_000_000, 0)
	token, err := AppJWT("123", key, now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		IssuedAt  int64  `json:"iat"`
		ExpiresAt int64  `json:"exp"`
		Issuer    string `json:"iss"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Issuer != "123" || claims.IssuedAt != now.Unix()-60 {
		t.Fatalf("claims = %+v", claims)
	}
	if claims.ExpiresAt-now.Unix() > 600 {
		t.Fatal("exp more than 10 minutes ahead")
	}
}

type fakeGitHub struct {
	t        *testing.T
	key      *rsa.PublicKey
	calls    atomic.Int32
	lastBody tokenRequest
	reply    func(req tokenRequest) any
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	if r.Method != http.MethodPost || r.URL.Path != "/app/installations/42/access_tokens" {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("X-GitHub-Api-Version") != apiVersion {
		http.Error(w, "version", http.StatusBadRequest)
		return
	}
	appJWT := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	parts := strings.Split(appJWT, ".")
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if rsa.VerifyPKCS1v15(f.key, crypto.SHA256, digest[:], signature) != nil {
		http.Error(w, "bad jwt", http.StatusUnauthorized)
		return
	}
	if err := json.NewDecoder(r.Body).Decode(&f.lastBody); err != nil {
		http.Error(w, "body", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(f.reply(f.lastBody))
}

func echoScope(req tokenRequest) any {
	repos := []map[string]string{}
	for _, r := range req.Repositories {
		repos = append(repos, map[string]string{"name": r})
	}
	return map[string]any{
		"token":        "ghs_minted",
		"expires_at":   time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"permissions":  req.Permissions,
		"repositories": repos,
	}
}

func scope() *policy.GitHubScope {
	return &policy.GitHubScope{
		InstallationID: 42,
		Repositories:   []string{"laissez"},
		Permissions:    map[string]string{"contents": "read"},
	}
}

func newTestClient(t *testing.T, reply func(tokenRequest) any) (*Client, *fakeGitHub) {
	key := testKey(t)
	fake := &fakeGitHub{t: t, key: &key.PublicKey, reply: reply}
	srv := httptest.NewTLSServer(fake)
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Timeout = 5 * time.Second
	return NewClient("123", key, srv.URL, client, time.Now), fake
}

func TestTokenMintsScopedAndCaches(t *testing.T) {
	c, fake := newTestClient(t, echoScope)
	tok, err := c.Token(context.Background(), scope())
	if err != nil {
		t.Fatal(err)
	}
	if tok.Value != "ghs_minted" {
		t.Fatalf("token = %q", tok.Value)
	}
	if got := fake.lastBody; len(got.Repositories) != 1 || got.Permissions["contents"] != "read" {
		t.Fatalf("request scope = %+v", got)
	}
	if _, err := c.Token(context.Background(), scope()); err != nil {
		t.Fatal(err)
	}
	if fake.calls.Load() != 1 {
		t.Fatalf("minted %d times, want 1", fake.calls.Load())
	}
}

func TestTokenRejectsBroaderGrant(t *testing.T) {
	for name, reply := range map[string]func(tokenRequest) any{
		"higher level": func(req tokenRequest) any {
			r := echoScope(req).(map[string]any)
			r["permissions"] = map[string]string{"contents": "write"}
			return r
		},
		"extra permission": func(req tokenRequest) any {
			r := echoScope(req).(map[string]any)
			r["permissions"] = map[string]string{"contents": "read", "administration": "read"}
			return r
		},
		"extra repository": func(req tokenRequest) any {
			r := echoScope(req).(map[string]any)
			r["repositories"] = []map[string]string{{"name": "laissez"}, {"name": "secrets"}}
			return r
		},
		"expired": func(req tokenRequest) any {
			r := echoScope(req).(map[string]any)
			r["expires_at"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
			return r
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := newTestClient(t, reply)
			if _, err := c.Token(context.Background(), scope()); !errors.Is(err, ErrMint) {
				t.Fatalf("Token = %v, want ErrMint", err)
			}
		})
	}
}

// GitHub gives every installation token metadata=read, asked for or not.
func TestTokenAcceptsMandatoryMetadataRead(t *testing.T) {
	granted := func(level string) func(tokenRequest) any {
		return func(req tokenRequest) any {
			r := echoScope(req).(map[string]any)
			r["permissions"] = map[string]string{"contents": "read", "metadata": level}
			return r
		}
	}
	c, _ := newTestClient(t, granted("read"))
	if _, err := c.Token(context.Background(), scope()); err != nil {
		t.Fatalf("metadata=read: %v", err)
	}
	for _, level := range []string{"write", "admin", ""} {
		c, _ = newTestClient(t, granted(level))
		if _, err := c.Token(context.Background(), scope()); !errors.Is(err, ErrMint) {
			t.Fatalf("metadata=%s: %v, want ErrMint", level, err)
		}
	}
}

func TestTokenRefusesUnscoped(t *testing.T) {
	c, fake := newTestClient(t, echoScope)
	s := scope()
	s.Repositories = nil
	if _, err := c.Token(context.Background(), s); !errors.Is(err, ErrMint) {
		t.Fatalf("Token = %v", err)
	}
	if fake.calls.Load() != 0 {
		t.Fatal("called GitHub for an unscoped token")
	}
}

func TestGitSmartHTTPPath(t *testing.T) {
	yes := [][3]string{
		{"GET", "/o/r.git/info/refs", "service=git-upload-pack"},
		{"GET", "/o/r/info/refs", "service=git-receive-pack"},
		{"POST", "/o/r.git/git-upload-pack", ""},
		{"POST", "/o/r/git-receive-pack", ""},
	}
	no := [][3]string{
		{"GET", "/o/r", ""},
		{"GET", "/o/r.git/info/refs", ""},
		{"GET", "/login", ""},
		{"POST", "/o/r/settings", ""},
		{"PUT", "/o/r/git-upload-pack", ""},
		{"GET", "//r/info/refs", "service=git-upload-pack"},
	}
	for _, c := range yes {
		if !IsGitSmartHTTPPath(c[0], c[1], c[2]) {
			t.Errorf("%v not recognised", c)
		}
	}
	for _, c := range no {
		if IsGitSmartHTTPPath(c[0], c[1], c[2]) {
			t.Errorf("%v recognised", c)
		}
	}
	if GitAuthorization("t") != "Basic eC1hY2Nlc3MtdG9rZW46dA==" {
		t.Fatal("git authorization encoding")
	}
}
