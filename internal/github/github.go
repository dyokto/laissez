// Package github mints GitHub App installation access tokens.
//
// References:
//   - "Generating a JSON Web Token (JWT) for a GitHub App",
//     https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app
//   - "Create an installation access token for an app",
//     https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app
//   - "Authenticating as a GitHub App installation",
//     https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dyokto/laissez/internal/policy"
	"github.com/dyokto/laissez/internal/tokencache"
)

const (
	// apiVersion pins the REST API version (GitHub REST API, "API versions").
	apiVersion = "2022-11-28"
	// responseSizeMax bounds the token response.
	responseSizeMax = 1 << 20
	// renewBefore drops a cached token five minutes before it expires.
	renewBefore = 5 * time.Minute
	// cacheEntriesMax bounds the token cache. Keys are policy scopes, so the
	// policy size bounds them too; this is a second limit.
	cacheEntriesMax = 1024
	// jwtBackdate and jwtLifetime follow the GitHub App JWT guidance: iat 60
	// seconds in the past against clock drift, exp at most 10 minutes ahead.
	jwtBackdate = 60 * time.Second
	jwtLifetime = 9 * time.Minute
)

// ErrMint is wrapped by every minting failure.
var ErrMint = errors.New("github: mint installation token")

// Token is a minted installation access token.
type Token struct {
	Value     string
	ExpiresAt time.Time
}

// Client mints installation tokens for one GitHub App.
type Client struct {
	appID   string
	key     *rsa.PrivateKey
	baseURL string
	http    *http.Client
	now     func() time.Time
	cache   *tokencache.Cache[Token]
	onMint  func(Token)

	mintMu  sync.Mutex
	drained bool
	mints   sync.WaitGroup
}

// NewClient returns a Client. httpClient must have a timeout.
func NewClient(appID string, key *rsa.PrivateKey, baseURL string, httpClient *http.Client,
	now func() time.Time) *Client {
	return &Client{
		appID:   appID,
		key:     key,
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    httpClient,
		now:     now,
		cache:   tokencache.New[Token](cacheEntriesMax, renewBefore, now),
	}
}

// OnMint makes f see every token minted from now on. Call it before the
// first Token.
func (c *Client) OnMint(f func(Token)) { c.onMint = f }

// Drain refuses new mints and waits for those in progress. After it, the
// OnMint function has seen every token GitHub returned.
func (c *Client) Drain() {
	c.mintMu.Lock()
	c.drained = true
	c.mintMu.Unlock()
	c.mints.Wait()
}

func (c *Client) startMint() error {
	c.mintMu.Lock()
	defer c.mintMu.Unlock()
	if c.drained {
		return fmt.Errorf("%w: shutting down", ErrMint)
	}
	c.mints.Add(1)
	return nil
}

// ParsePrivateKey reads a PEM RSA private key, PKCS #1 (what GitHub
// generates) or PKCS #8.
func ParsePrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("github: private key is not PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("github: private key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("github: private key is not RSA")
	}
	return key, nil
}

// AppJWT returns the JWT that authenticates as the App: RS256, iss = App ID
// (or client ID), iat 60 s in the past, exp under 10 minutes ahead.
func AppJWT(appID string, key *rsa.PrivateKey, now time.Time) (string, error) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{
		"iat": now.Add(-jwtBackdate).Unix(),
		"exp": now.Add(jwtLifetime).Unix(),
		"iss": appID,
	})
	if err != nil {
		return "", fmt.Errorf("github: jwt claims: %w", err)
	}
	signed := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("github: jwt signature: %w", err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// Token returns a token for scope, from cache or freshly minted.
func (c *Client) Token(ctx context.Context, scope *policy.GitHubScope) (Token, error) {
	if scope == nil {
		return Token{}, fmt.Errorf("%w: no scope", ErrMint)
	}
	if len(scope.Repositories) == 0 {
		return Token{}, fmt.Errorf("%w: refusing an unscoped token", ErrMint)
	}
	return c.cache.Get(ctx, ScopeKey(scope), func(ctx context.Context) (Token, time.Time, error) {
		if err := c.startMint(); err != nil {
			return Token{}, time.Time{}, err
		}
		defer c.mints.Done()
		if c.onMint != nil {
			// A canceled request can still leave a token at GitHub that
			// nobody here knows. The HTTP client's timeout still applies.
			ctx = context.WithoutCancel(ctx)
		}
		t, err := c.mint(ctx, scope)
		if err == nil && c.onMint != nil {
			c.onMint(t)
		}
		return t, t.ExpiresAt, err
	})
}

// ScopeKey is a stable string for a scope. Repositories are sorted by
// policy.New; permission names are sorted here.
func ScopeKey(scope *policy.GitHubScope) string {
	var b strings.Builder
	b.WriteString(strconv.FormatInt(scope.InstallationID, 10))
	b.WriteString("|")
	b.WriteString(strings.Join(scope.Repositories, ","))
	b.WriteString("|")
	for i, name := range sortedKeys(scope.Permissions) {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(name + "=" + scope.Permissions[name])
	}
	return b.String()
}

// tokenRequest is the request body of "Create an installation access token
// for an app": repository names and the permissions to grant.
type tokenRequest struct {
	Repositories []string          `json:"repositories"`
	Permissions  map[string]string `json:"permissions"`
}

// tokenResponse is the 201 response body, as much as laissez reads.
type tokenResponse struct {
	Token        string            `json:"token"`
	ExpiresAt    time.Time         `json:"expires_at"`
	Permissions  map[string]string `json:"permissions"`
	Repositories []struct {
		Name string `json:"name"`
	} `json:"repositories"`
}

func (c *Client) mint(ctx context.Context, scope *policy.GitHubScope) (Token, error) {
	appJWT, err := AppJWT(c.appID, c.key, c.now())
	if err != nil {
		return Token{}, fmt.Errorf("%w: %w", ErrMint, err)
	}
	body, err := json.Marshal(tokenRequest{
		Repositories: scope.Repositories,
		Permissions:  scope.Permissions,
	})
	if err != nil {
		return Token{}, fmt.Errorf("%w: %w", ErrMint, err)
	}
	url := c.baseURL + "/app/installations/" +
		strconv.FormatInt(scope.InstallationID, 10) + "/access_tokens"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return Token{}, fmt.Errorf("%w: %w", ErrMint, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+appJWT)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	resp, err := c.http.Do(req)
	if err != nil {
		return Token{}, fmt.Errorf("%w: %w", ErrMint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, responseSizeMax))
		return Token{}, fmt.Errorf("%w: status %d", ErrMint, resp.StatusCode)
	}
	var parsed tokenResponse
	limited := io.LimitReader(resp.Body, responseSizeMax)
	if err := json.NewDecoder(limited).Decode(&parsed); err != nil {
		return Token{}, fmt.Errorf("%w: response: %w", ErrMint, err)
	}
	if err := c.checkResponse(scope, &parsed); err != nil {
		if parsed.Token == "" {
			return Token{}, err
		}
		// Nobody will use this token, but it works until it is revoked.
		refused := Token{Value: parsed.Token}
		if revokeErr := c.Revoke(context.WithoutCancel(ctx), refused); revokeErr != nil {
			err = fmt.Errorf("%w; %w", err, revokeErr)
		}
		return Token{}, err
	}
	return Token{Value: parsed.Token, ExpiresAt: parsed.ExpiresAt}, nil
}

// checkResponse fails closed if GitHub granted more than was asked: a
// permission not requested, a higher level than requested, or a repository
// not requested.
func (c *Client) checkResponse(scope *policy.GitHubScope, r *tokenResponse) error {
	if r.Token == "" {
		return fmt.Errorf("%w: empty token", ErrMint)
	}
	if !r.ExpiresAt.After(c.now()) {
		return fmt.Errorf("%w: token already expired", ErrMint)
	}
	for name, granted := range r.Permissions {
		// GitHub adds metadata=read, which every App must have, to tokens
		// that did not ask for it. Any other level of it is refused below.
		if name == "metadata" && granted == "read" {
			continue
		}
		requested, ok := scope.Permissions[name]
		if !ok {
			return fmt.Errorf("%w: GitHub granted unrequested permission %q", ErrMint, name)
		}
		if level(granted) > level(requested) {
			return fmt.Errorf("%w: GitHub granted %s=%s, requested %s",
				ErrMint, name, granted, requested)
		}
	}
	for _, repo := range r.Repositories {
		if !containsFold(scope.Repositories, repo.Name) {
			return fmt.Errorf("%w: GitHub granted unrequested repository %q", ErrMint, repo.Name)
		}
	}
	return nil
}

// level orders permission levels. Unknown levels rank highest, so they are
// never accepted as a narrowing.
func level(l string) int {
	switch l {
	case "read":
		return 1
	case "write":
		return 2
	case "admin":
		return 3
	default:
		return 100
	}
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}
