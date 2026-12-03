package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/audit"
	"github.com/dyokto/laissez/internal/config"
	"github.com/dyokto/laissez/internal/identity"
	"github.com/dyokto/laissez/internal/policy"
	"github.com/dyokto/laissez/internal/spiffeid"
)

var rootCreds = Credentials{AccessKeyID: "AKIDROOT", SecretAccessKey: "root-secret"}

// FakeSTS checks the signature and parameters of AssumeRole calls.
type fakeSTS struct {
	t      *testing.T
	calls  atomic.Int32
	last   url.Values
	status int
}

func (f *fakeSTS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	body, _ := io.ReadAll(r.Body)
	check, _ := http.NewRequest(r.Method, "https://"+r.Host+r.URL.RequestURI(),
		bytes.NewReader(body))
	check.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	at, _ := time.Parse(amzDateFormat, r.Header.Get("X-Amz-Date"))
	SignV4(check, body, rootCreds, "us-east-1", "sts", at)
	if check.Header.Get("Authorization") != r.Header.Get("Authorization") {
		http.Error(w, "<ErrorResponse/>", http.StatusForbidden)
		return
	}
	f.last, _ = url.ParseQuery(string(body))
	if f.status != 0 {
		http.Error(w, "<ErrorResponse/>", f.status)
		return
	}
	fmt.Fprintf(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials>
<AccessKeyId>ASIATEMP</AccessKeyId><SecretAccessKey>temp-secret</SecretAccessKey>
<SessionToken>session-token-%d</SessionToken><Expiration>%s</Expiration>
</Credentials></AssumeRoleResult></AssumeRoleResponse>`,
		f.calls.Load(), time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339))
}

func newFakeSTS(t *testing.T) (*STS, *fakeSTS, string) {
	fake := &fakeSTS{t: t}
	srv := httptest.NewTLSServer(fake)
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Timeout = 5 * time.Second
	return NewSTS(srv.URL, "us-east-1", rootCreds, client, time.Now), fake, srv.URL
}

func mustID(t *testing.T, s string) spiffeid.ID {
	t.Helper()
	id, err := spiffeid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAssumeRole(t *testing.T) {
	sts, fake, _ := newFakeSTS(t)
	agent := mustID(t, "spiffe://example.org/agent/coder")
	s, err := sts.AssumeRole(context.Background(), AssumeRoleInput{
		RoleARN: "arn:aws:iam::123456789012:role/agent", SessionPolicy: `{"a":1}`, Agent: agent,
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.Credentials.AccessKeyID != "ASIATEMP" {
		t.Fatalf("session = %+v", s)
	}
	want := map[string]string{
		"Action": "AssumeRole", "DurationSeconds": "900", "Policy": `{"a":1}`,
		"SourceIdentity":  "example.org@agent@coder",
		"RoleSessionName": "example.org@agent@coder",
	}
	for k, v := range want {
		if fake.last.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, fake.last.Get(k), v)
		}
	}
}

func TestAssumeRoleFailsClosed(t *testing.T) {
	sts, fake, _ := newFakeSTS(t)
	fake.status = http.StatusForbidden
	_, err := sts.AssumeRole(context.Background(), AssumeRoleInput{
		RoleARN: "arn:aws:iam::123456789012:role/agent", SessionPolicy: "{}",
		Agent: mustID(t, "spiffe://example.org/a"),
	})
	if !errors.Is(err, ErrAssumeRole) {
		t.Fatalf("err = %v", err)
	}
	if _, err := sts.AssumeRole(context.Background(), AssumeRoleInput{}); err == nil {
		t.Fatal("empty input accepted")
	}
}

func TestSourceIdentity(t *testing.T) {
	cases := map[string]string{
		"spiffe://example.org/agent/coder": "example.org@agent@coder",
		"spiffe://a":                       "a@",
	}
	for in, want := range cases {
		if got := SourceIdentity(mustID(t, in)); got != want {
			t.Errorf("SourceIdentity(%s) = %q, want %q", in, got, want)
		}
	}
	long := mustID(t, "spiffe://example.org/"+strings.Repeat("x", 100))
	got := SourceIdentity(long)
	if len(got) != 64 {
		t.Fatalf("long SourceIdentity length %d", len(got))
	}
	other := mustID(t, "spiffe://example.org/"+strings.Repeat("x", 101))
	if SourceIdentity(other) == got {
		t.Fatal("truncated identities collide")
	}
}

func credentialServer(t *testing.T) (*CredentialServer, *fakeSTS, *bytes.Buffer) {
	sts, fake, url := newFakeSTS(t)
	p, err := policy.New(&config.Config{Agents: []config.Agent{
		{SPIFFEID: "spiffe://example.org/aws", AWS: &config.AgentAWS{
			RoleARN: "arn:aws:iam::123456789012:role/agent", SessionPolicy: "{}"}},
		{SPIFFEID: "spiffe://example.org/noaws"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	auth := func(h string) (identity.Identity, error) {
		switch h {
		case "aws-token":
			return identity.Identity{ID: mustID(t, "spiffe://example.org/aws")}, nil
		case "noaws-token":
			return identity.Identity{ID: mustID(t, "spiffe://example.org/noaws")}, nil
		}
		return identity.Identity{}, identity.ErrUnauthenticated
	}
	c := NewCredentialServer(sts, url, p, audit.New(&log, time.Now),
		slog.New(slog.DiscardHandler), time.Now, auth)
	return c, fake, &log
}

func TestCredentialServer(t *testing.T) {
	c, fake, log := credentialServer(t)
	get := func(auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, CredentialsPath, nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		return w
	}
	w := get("aws-token")
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var body containerCredentials
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Token != "session-token-1" || body.AccessKeyID != "ASIATEMP" {
		t.Fatalf("body = %+v", body)
	}
	if get("aws-token").Code != http.StatusOK || fake.calls.Load() != 1 {
		t.Fatalf("session not cached: %d calls", fake.calls.Load())
	}
	for auth, want := range map[string]int{
		"": http.StatusUnauthorized, "wrong": http.StatusUnauthorized,
		"noaws-token": http.StatusForbidden,
	} {
		if got := get(auth).Code; got != want {
			t.Errorf("auth %q: status %d, want %d", auth, got, want)
		}
	}
	if strings.Contains(log.String(), "temp-secret") ||
		strings.Contains(log.String(), "session-token-1") {
		t.Fatal("credential in audit log")
	}
}
