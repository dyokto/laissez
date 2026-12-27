package launch

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/proxy"
	"github.com/dyokto/laissez/internal/testpki"
)

const minted = "ghs_minted_for_test"

// testKey is shared: generating one takes most of a second under -race.
var testKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

// fakeGitHub is api.github.com and github.com: App endpoints, one repository
// served by the real git http-backend, and an echo for other API calls.
type fakeGitHub struct {
	backend *cgi.Handler

	mu        sync.Mutex
	mintBody  string
	mintCode  int
	revoked   int
	apiTokens []string
	gitDenied int
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	authorization := r.Header.Get("Authorization")
	if r.Host == gitHost {
		if user, password, _ := r.BasicAuth(); user != "x-access-token" || password != minted {
			f.gitDenied++
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		f.backend.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/repos/acme/app/installation":
		_, _ = w.Write([]byte(`{"id":42}`))
	case r.URL.Path == "/app/installations/42/access_tokens":
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		f.mintBody = body.String()
		if f.mintCode != 0 {
			w.WriteHeader(f.mintCode)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token": minted, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"permissions": map[string]string{"contents": "read", "metadata": "read"},
		})
	case r.URL.Path == "/installation/token" && r.Method == http.MethodDelete:
		if authorization == "Bearer "+minted {
			f.revoked++
		}
		w.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(r.URL.Path, "/installation"):
		w.WriteHeader(http.StatusNotFound)
	default:
		f.apiTokens = append(f.apiTokens, authorization)
		_, _ = w.Write([]byte(`{"full_name":"acme/app"}`))
	}
}

type fixture struct {
	fake   *fakeGitHub
	opts   Options
	stdout bytes.Buffer
	stderr bytes.Buffer
	audit  string
}

func git(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func newFixture(t *testing.T, script string) *fixture {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "srv")
	bare := filepath.Join(root, "acme", "app.git")
	git(t, "init", "-q", "--bare", "-b", "main", bare)
	git(t, "-C", bare, "config", "http.receivepack", "true")
	execPath, err := exec.CommandContext(t.Context(), "git", "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{audit: filepath.Join(dir, "state", "audit.jsonl")}
	f.fake = &fakeGitHub{backend: &cgi.Handler{
		Path: filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend"),
		Env:  []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"},
	}}
	authority := testpki.NewCA(t, "fake github")
	srv := httptest.NewUnstartedServer(f.fake)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{authority.IssueServer(t, apiHost, gitHost)},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	key, err := testKey()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "app.pem")
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	scope, err := NewScope([]string{"acme/app"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	addr := srv.Listener.Addr().String()
	f.opts = Options{
		Scope: scope, AppID: "1", PrivateKeyFile: keyFile, AuditFile: f.audit,
		Command: []string{"sh", "-ec", script},
		Environ: []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir, "WORK=" + dir,
			"GH_TOKEN=ghp_the_users_own", "GITHUB_TOKEN=ghp_the_users_own",
			"SSH_AUTH_SOCK=/agent", "LAISSEZ_GITHUB_APP_KEY_FILE=" + keyFile,
			"GIT_CONFIG_COUNT=2",
			"GIT_CONFIG_KEY_0=user.name", "GIT_CONFIG_VALUE_0=t",
			"GIT_CONFIG_KEY_1=user.email", "GIT_CONFIG_VALUE_1=t@example.com",
		},
		Stdout: &f.stdout, Stderr: &f.stderr,
		Upstream: &proxy.Upstream{Roots: authority.Pool(), Resolve: map[string]string{
			apiHost + ":443": addr, gitHost + ":443": addr,
		}},
		Log: slog.New(slog.DiscardHandler),
	}
	return f
}

func (f *fixture) run(t *testing.T) int {
	t.Helper()
	code, err := Run(t.Context(), f.opts)
	if err != nil {
		t.Fatalf("%v\n%s", err, f.stderr.String())
	}
	return code
}

func (f *fixture) auditLog(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(f.audit)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestGitPushAndCloneWithoutACredential(t *testing.T) {
	f := newFixture(t, `
		cd "$WORK"
		git clone -q git@github.com:acme/app.git one
		cd one && git switch -qc main
		echo hello > file && git add file && git commit -qm first
		git push -q origin main
		git clone -q https://github.com/acme/app.git ../two
		cat ../two/file
		env`)
	if code := f.run(t); code != 0 {
		t.Fatalf("exit %d\n%s", code, f.stderr.String())
	}
	out := f.stdout.String()
	if !strings.HasPrefix(out, "hello\n") {
		t.Fatalf("clone did not return the pushed file:\n%s", out)
	}
	for _, secret := range []string{minted, "ghp_the_users_own", "SSH_AUTH_SOCK", "LAISSEZ_"} {
		if strings.Contains(out, secret) {
			t.Errorf("%q reached the command", secret)
		}
	}
	want := `{"repositories":["app"],"permissions":{"contents":"read"}}`
	if f.fake.mintBody != want {
		t.Errorf("mint request %s, want %s", f.fake.mintBody, want)
	}
	if f.fake.revoked != 1 {
		t.Errorf("token revoked %d times, want 1", f.fake.revoked)
	}
	if log := f.auditLog(t); !strings.Contains(log, `"identity_method":"run-token"`) ||
		strings.Contains(log, minted) {
		t.Errorf("audit log:\n%s", log)
	}
}

func TestGhUsesTheMintedToken(t *testing.T) {
	if _, err := exec.LookPath("gh"); err != nil {
		t.Skip("gh is not installed")
	}
	f := newFixture(t, `gh api repos/acme/app --jq .full_name`)
	if code := f.run(t); code != 0 || f.stdout.String() != "acme/app\n" {
		t.Fatalf("exit %d, %q\n%s", code, f.stdout.String(), f.stderr.String())
	}
	if len(f.fake.apiTokens) != 1 || f.fake.apiTokens[0] != "Bearer "+minted {
		t.Fatalf("GitHub saw %q", f.fake.apiTokens)
	}
}

// Another process of the same user can find the port and the socket, but
// not use them without the run token.
func TestBrokerRefusesOtherCallers(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	f := newFixture(t, `
		addr=${GIT_CONFIG_VALUE_2##*@}
		dir=${GH_CONFIG_DIR%/gh}
		status() { curl -s -o /dev/null "$@" || true; }
		status -w '%{http_connect}\n' --cacert "$dir/ca.pem" -x "http://$addr" \
			https://github.com/acme/app.git/info/refs
		status -w '%{http_connect}\n' --cacert "$dir/ca.pem" -x "http://laissez:guess@$addr" \
			https://github.com/acme/app.git/info/refs
		status -w '%{http_connect}\n' -x "http://laissez:$GH_TOKEN@$addr" https://example.com/
		status -w '%{http_code}\n' --unix-socket "$dir/api.sock" http://api.github.com/user
		status -w '%{http_code}\n' --unix-socket "$dir/api.sock" \
			-H 'Authorization: token guess' http://api.github.com/user
		status -w '%{http_code}\n' --unix-socket "$dir/api.sock" \
			-H "Authorization: token $GH_TOKEN" http://uploads.github.com/user`)
	if code := f.run(t); code != 0 {
		t.Fatalf("exit %d\n%s", code, f.stderr.String())
	}
	if got, want := f.stdout.String(), "407\n407\n403\n401\n401\n421\n"; got != want {
		t.Fatalf("statuses %q, want %q", got, want)
	}
	if len(f.fake.apiTokens) != 0 || f.fake.gitDenied != 0 {
		t.Fatal("a refused request reached GitHub")
	}
}

func TestExitCodes(t *testing.T) {
	for script, want := range map[string]int{"exit 3": 3, "kill -TERM $$": 143} {
		f := newFixture(t, script)
		if code := f.run(t); code != want {
			t.Errorf("%q: exit %d, want %d", script, code, want)
		}
	}
}

func TestCommandDoesNotStartWithoutAToken(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"mint refused":      func(f *fixture) { f.fake.mintCode = http.StatusUnprocessableEntity },
		"app not installed": func(f *fixture) { f.opts.Scope.Repositories = []string{"other"} },
		"no key":            func(f *fixture) { f.opts.PrivateKeyFile = "/nonexistent" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "echo started")
			change(f)
			if _, err := Run(context.Background(), f.opts); err == nil {
				t.Fatal("no error")
			}
			if f.stdout.Len() != 0 {
				t.Fatal("the command ran")
			}
		})
	}
}

func TestRunDirectoryIsRemoved(t *testing.T) {
	f := newFixture(t, `echo "$GH_CONFIG_DIR"`)
	f.run(t)
	if _, err := os.Stat(strings.TrimSpace(f.stdout.String())); !os.IsNotExist(err) {
		t.Fatalf("run directory is still there: %v", err)
	}
}

func TestNewScopeRejects(t *testing.T) {
	for _, c := range []struct{ repositories, permissions []string }{
		{nil, nil},
		{[]string{"app"}, nil},
		{[]string{"acme/"}, nil},
		{[]string{"acme/.."}, nil},
		{[]string{"acme/a/b"}, nil},
		{[]string{"acme/a", "other/b"}, nil},
		{[]string{"acme/a"}, []string{"contents"}},
		{[]string{"acme/a"}, []string{"contents=admin"}},
		{[]string{"acme/a"}, []string{"Contents=read"}},
	} {
		if s, err := NewScope(c.repositories, c.permissions); err == nil {
			t.Errorf("NewScope(%q, %q) = %+v, want an error", c.repositories, c.permissions, s)
		}
	}
}
