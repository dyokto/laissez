package launch

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/github"
	"github.com/dyokto/laissez/internal/proxy"
	"github.com/dyokto/laissez/internal/testpki"
)

// TestMain lets git in the tests run this binary as "laissez git-ssh".
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == GitSSHArg {
		fmt.Fprintln(os.Stderr, GitSSH(context.Background(), os.Args[2:]))
		os.Exit(1)
	}
	os.Exit(m.Run())
}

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
	mints     int
	lifetime  time.Duration
	onMint    func(n int)
	revoked   int
	apiTokens []string
	gitDenied int
	onLookup  func()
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
		if f.onLookup != nil {
			f.onLookup()
		}
		_, _ = w.Write([]byte(`{"id":42}`))
	case r.URL.Path == "/repos/acme/elsewhere/installation":
		_, _ = w.Write([]byte(`{"id":43}`))
	case r.URL.Path == "/app/installations/42/access_tokens",
		r.URL.Path == "/app/installations/43/access_tokens":
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		f.mintBody = body.String()
		if f.mintCode != 0 {
			w.WriteHeader(f.mintCode)
			return
		}
		f.mints++
		if f.onMint != nil {
			f.onMint(f.mints)
		}
		expires := time.Now().Add(cmp.Or(f.lifetime, time.Hour))
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token": minted, "expires_at": expires.UTC().Format(time.RFC3339),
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
			"COPILOT_GITHUB_TOKEN=ghp_the_users_own", "SSH_AUTH_SOCK=/agent",
			"LAISSEZ_GITHUB_APP_KEY_FILE=" + keyFile,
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
			-H "Authorization: token $GH_TOKEN" http://uploads.github.com/user
		status -w '%{http_code}\n' --unix-socket "$dir/api.sock" -X DELETE \
			-H "Authorization: token $GH_TOKEN" http://api.github.com/installation/token
		status -w '%{http_code}\n' --cacert "$dir/ca.pem" -x "http://laissez:$GH_TOKEN@$addr" \
			-X DELETE https://api.github.com/installation/token
		for path in //installation/token /x/../installation/token /Installation/Token/ \
			/installation%2Ftoken; do
			status -w '%{http_code}\n' --path-as-is --unix-socket "$dir/api.sock" -X DELETE \
				-H "Authorization: token $GH_TOKEN" "http://api.github.com$path"
		done
		status -w '%{http_code}\n' --unix-socket "$dir/api.sock" -X DELETE \
			--request-target 'x:https://api.github.com/installation/token' \
			-H "Authorization: token $GH_TOKEN" http://api.github.com/`)
	if code := f.run(t); code != 0 {
		t.Fatalf("exit %d\n%s", code, f.stderr.String())
	}
	if got, want := f.stdout.String(), "407\n407\n403\n401\n401\n421\n"+
		strings.Repeat("403\n", 6)+"400\n"; got != want {
		t.Fatalf("statuses %q, want %q", got, want)
	}
	if len(f.fake.apiTokens) != 0 || f.fake.gitDenied != 0 || f.fake.revoked != 1 {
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

func TestRepositoriesInDifferentInstallationsAreRefused(t *testing.T) {
	for _, repositories := range [][]string{{"app", "elsewhere"}, {"elsewhere", "app"}} {
		f := newFixture(t, "echo started")
		f.opts.Scope.Repositories = repositories
		_, err := Run(t.Context(), f.opts)
		if err == nil || !strings.Contains(err.Error(), "different installations") {
			t.Errorf("%q: err %v", repositories, err)
		}
		if f.stdout.Len() != 0 || f.fake.mintBody != "" {
			t.Errorf("%q: stdout %q, minted %s", repositories, f.stdout.String(), f.fake.mintBody)
		}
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

// userGit gives the fixture a ~/.gitconfig and an ssh that records its
// arguments, knows the alias github-work, and otherwise connects to the host
// it is given.
func (f *fixture) userGit(t *testing.T, gitconfig string) (sshLog string) {
	t.Helper()
	home := filepath.Dir(f.opts.PrivateKeyFile)
	bin := filepath.Join(home, "bin")
	sshLog = filepath.Join(home, "ssh.log")
	script := `#!/bin/sh
if [ "$1" = -G ]; then
	for arg; do
		case "$arg" in
		*github-work) echo "hostname GitHub.com" ;;
		-*) ;;
		*.com) echo "hostname ${arg#*@}" ;;
		esac
	done
	exit
fi
echo "$*" >> "` + sshLog + `"
exit 1
`
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // a test program has to be executable
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(gitconfig), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.opts.Environ[0] = "PATH=" + bin + ":" + os.Getenv("PATH")
	return sshLog
}

func TestUserRuleForSSHDoesNotSkipTheBroker(t *testing.T) {
	f := newFixture(t, `
		cd "$WORK"
		git clone -q https://github.com/acme/app.git one
		cd one && git switch -qc main
		git commit -q --allow-empty -m first
		git push -q origin main`)
	sshLog := f.userGit(t, "[url \"git@github.com:\"]\n"+
		"\tinsteadOf = https://github.com/\n\tpushInsteadOf = https://github.com/\n"+
		"[credential]\n\thelper = store\n")
	if code := f.run(t); code != 0 {
		t.Fatalf("exit %d\n%s", code, f.stderr.String())
	}
	if _, err := os.Stat(sshLog); !os.IsNotExist(err) {
		t.Error("git used ssh")
	}
	home := filepath.Dir(f.opts.PrivateKeyFile)
	if saved, _ := os.ReadFile(filepath.Join(home, ".git-credentials")); len(saved) != 0 {
		t.Errorf("git saved a credential: %s", saved)
	}
	if !strings.Contains(f.auditLog(t), "git-receive-pack") {
		t.Error("the push is not in the audit log")
	}
}

func TestSSHToGitHubIsRefused(t *testing.T) {
	f := newFixture(t, `
		for url in git@github-work:acme/app.git ssh://git@ssh.github.com:443/acme/app.git \
			github.com:acme/app.git https://github.com/other/repo.git; do
			git ls-remote "$url" 2>&1 | grep -oE 'refusing SSH to [a-z.]+'
		done
		git ls-remote git@gitlab.com:acme/app.git || true
		git ls-remote git@notgithub.com:acme/app.git || true`)
	sshLog := f.userGit(t, "[url \"git@github.com:\"]\n\tinsteadOf = https://github.com/\n")
	want := "refusing SSH to github.com\nrefusing SSH to ssh.github.com\n" +
		strings.Repeat("refusing SSH to github.com\n", 2)
	if code := f.run(t); code != 0 || f.stdout.String() != want {
		t.Fatalf("exit %d, %q\n%s", code, f.stdout.String(), f.stderr.String())
	}
	log, err := os.ReadFile(sshLog)
	if err != nil || strings.Count(string(log), "\n") != 2 ||
		!strings.Contains(string(log), "git@gitlab.com") ||
		!strings.Contains(string(log), "git@notgithub.com") {
		t.Fatalf("ssh ran with %q, %v; want gitlab.com and notgithub.com only", log, err)
	}
}

func TestGitSSHRefusesWhenTheHostIsUnknown(t *testing.T) {
	for name, answer := range map[string]string{
		"ssh -G fails": "echo hostname gitlab.com; exit 1", "no hostname": "echo user git",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			ran := filepath.Join(dir, "ran")
			ssh := filepath.Join(dir, "ssh")
			script := "#!/bin/sh\nif [ \"$1\" = -G ]; then " + answer +
				"; exit; fi\ntouch " + ran + "\n"
			//nolint:gosec // a test program has to be executable
			if err := os.WriteFile(ssh, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			// A subprocess, because GitSSH replaces the process if it allows ssh.
			//nolint:gosec // this test binary
			cmd := exec.CommandContext(t.Context(), self, GitSSHArg, "git@gitlab.com", "x")
			cmd.Env = append(os.Environ(), envSSHCommand+"="+ssh)
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "cannot tell where ssh would connect") {
				t.Errorf("err %v, output %s", err, out)
			}
			if _, err := os.Stat(ran); !os.IsNotExist(err) {
				t.Error("ssh ran")
			}
		})
	}
}

func TestNoProxyDoesNotSkipTheBroker(t *testing.T) {
	for _, v := range []string{"*", "localhost, .github.com"} {
		f := newFixture(t, `git ls-remote https://github.com/acme/app.git`)
		f.opts.Environ = append(f.opts.Environ, "NO_PROXY="+v, "no_proxy="+v,
			"GIT_CONFIG_PARAMETERS='http.https://github.com.proxy='")
		if code := f.run(t); code != 0 {
			t.Errorf("NO_PROXY=%s: exit %d\n%s", v, code, f.stderr.String())
		}
	}
	got := proxyEverythingToGitHub([]string{"NO_PROXY=localhost,github.com,corp.example", "A=b"})
	if strings.Join(got, " ") != "NO_PROXY=localhost,corp.example A=b" {
		t.Errorf("got %q", got)
	}
	got = proxyEverythingToGitHub([]string{
		"NO_PROXY=gist.github.com,*.Gist.github.com:443,notgithub.com"})
	if strings.Join(got, " ") != "NO_PROXY=notgithub.com" {
		t.Errorf("got %q", got)
	}
	got = proxyEverythingToGitHub([]string{"https_proxy=http://p", "NO_PROXY=*", "A=b"})
	if strings.Join(got, " ") != "A=b" {
		t.Errorf("got %q", got)
	}
}

func TestCommandDoesNotStartIfGitWouldSkipTheBroker(t *testing.T) {
	for _, path := range []string{"acme", "acme/app", "acme/app.git"} {
		f := newFixture(t, "echo started")
		f.userGit(t, "[http \"https://github.com/"+path+"\"]\n\tproxy = http://127.0.0.1:1\n")
		if _, err := Run(t.Context(), f.opts); err == nil || f.stdout.Len() != 0 {
			t.Errorf("%s: err %v, stdout %q", path, err, f.stdout.String())
		}
		if f.fake.revoked != 1 {
			t.Errorf("%s: token revoked %d times, want 1", path, f.fake.revoked)
		}
	}
}

// github.com redirects these to https, which git would follow without laissez.
func TestRedirectingRemotesUseTheBroker(t *testing.T) {
	sites := "http://github.com https://www.github.com http://www.github.com"
	f := newFixture(t, `
		for site in `+sites+`; do
			git ls-remote --get-url $site/other/repo
			git ls-remote $site/acme/app.git
		done`)
	if code := f.run(t); code != 0 {
		t.Fatalf("exit %d\n%s", code, f.stderr.String())
	}
	want := strings.Repeat("https://github.com/other/repo\n", 3)
	if got := f.stdout.String(); got != want {
		t.Errorf("git would use %q, want %q", got, want)
	}
	// Naming the repository beats a user's rule for the whole site.
	f = newFixture(t, `git ls-remote http://github.com/acme/app.git`)
	f.userGit(t, "[url \"git@github.com:\"]\n\tinsteadOf = http://github.com/\n")
	if code := f.run(t); code != 0 {
		t.Errorf("exit %d\n%s", code, f.stderr.String())
	}
}

// These reach GitHub too, but no insteadOf rule matches them. The broker has
// to refuse them, and the user's own credential must not be asked for.
func TestOtherGitHubHostsAreRefused(t *testing.T) {
	f := newFixture(t, `
		for url in https://gist.github.com/abc.git https://user@gist.github.com/abc.git \
			https://user@www.github.com/acme/app.git http://gist.github.com/abc.git \
			http://user@github.com/acme/app.git http://GitHub.com/acme/app.git; do
			git ls-remote "$url" 2>&1 | grep -oE '(response|error:) 40[0-9]' ||
				echo "$url not refused"
		done`)
	f.opts.Environ = append(f.opts.Environ, "LC_ALL=C", "NO_PROXY=gist.github.com,www.github.com")
	asked := filepath.Join(filepath.Dir(f.opts.PrivateKeyFile), "asked")
	// curloptResolve keeps a request that skips the broker on this machine.
	f.userGit(t, "[credential]\n\thelper = \"!f() { echo x >> '"+asked+
		"'; echo username=me; echo password=own; }; f\"\n[http]\n"+
		"\tcurloptResolve = gist.github.com:443:127.0.0.1\n"+
		"\tcurloptResolve = gist.github.com:80:127.0.0.1\n"+
		"\tcurloptResolve = www.github.com:443:127.0.0.1\n"+
		"\tcurloptResolve = github.com:80:127.0.0.1\n")
	if code := f.run(t); code != 0 {
		t.Fatalf("exit %d\n%s", code, f.stderr.String())
	}
	want := strings.Repeat("response 403\n", 3) + strings.Repeat("error: 405\n", 3)
	if got := f.stdout.String(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if _, err := os.Stat(asked); !os.IsNotExist(err) {
		t.Error("git asked for the user's credential")
	}
	log := f.auditLog(t)
	if strings.Count(log, "destination not in policy") != 3 ||
		strings.Count(log, "only CONNECT is supported") != 3 || strings.Count(log, "\n") != 6 {
		t.Errorf("audit log:\n%s", log)
	}
}

// What git itself makes of the settings, over a user's global ones.
func TestGitConfigCoversEveryGitHubHost(t *testing.T) {
	home := t.TempDir()
	user := "[http]\n\tproxy = http://corp\n\tproxyAuthMethod = ntlm\n\tsslCAInfo = /corp\n" +
		"\tsslVerify = false\n[credential]\n\thelper = " +
		"\"!f() { echo username=me; echo password=own; }; f\"\n"
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(user), 0o600); err != nil {
		t.Fatal(err)
	}
	c := child{runToken: "run", proxyAddr: "127.0.0.1:1", caFile: "/ca.pem"}
	environ := childEnviron([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + home,
		"GIT_CONFIG_NOSYSTEM=1"}, c)
	ask := func(stdin string, args ...string) string {
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Env, cmd.Dir, cmd.Stdin = environ, home, strings.NewReader(stdin)
		out, _ := cmd.Output()
		return strings.TrimSpace(string(out))
	}
	for _, host := range []string{"github.com", "gist.github.com", "www.github.com"} {
		for _, scheme := range []string{"https", "http"} {
			want := map[string]string{"proxy": c.proxyURL(), "proxyAuthMethod": "basic"}
			if scheme == "https" {
				want["sslCAInfo"], want["sslVerify"] = c.caFile, "true"
			}
			for key, value := range want {
				got := ask("", "config", "--get-urlmatch", "http."+key, scheme+"://"+host+"/a/b")
				if got != value {
					t.Errorf("%s://%s: %s = %q, want %q", scheme, host, key, got, value)
				}
			}
			got := ask("protocol="+scheme+"\nhost="+host+"\n\n", "credential", "fill")
			if strings.Contains(got, "own") {
				t.Errorf("%s://%s: git would send the user's credential", scheme, host)
			}
		}
	}
	if got := ask("", "config", "--get-urlmatch", "http.proxy", "https://notgithub.com/"); got !=
		"http://corp" {
		t.Errorf("another host goes to %q", got)
	}
}

func TestUserCAFileDoesNotBreakGit(t *testing.T) {
	f := newFixture(t, `git ls-remote https://github.com/acme/app.git`)
	f.opts.Environ = append(f.opts.Environ, "GIT_SSL_CAINFO="+os.DevNull)
	if code := f.run(t); code != 0 {
		t.Fatalf("exit %d\n%s", code, f.stderr.String())
	}
}

// The Go runtime kills a process that writes to a closed stderr, so this
// needs a process of its own.
func TestClosedStderrStillRevokes(t *testing.T) {
	const inChild = "LAISSEZ_TEST_CLOSED_STDERR"
	if os.Getenv(inChild) != "" {
		f := newFixture(t, "true")
		f.fake.onLookup = func() {
			_, _ = os.Stderr.WriteString("x")
			time.Sleep(200 * time.Millisecond)
		}
		if code := f.run(t); code != 0 || f.fake.revoked != 1 {
			t.Fatalf("exit %d, token revoked %d times", code, f.fake.revoked)
		}
		return
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	//nolint:gosec // this test binary
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestClosedStderrStillRevokes$")
	cmd.Env = append(os.Environ(), inChild+"=1")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, w
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

func TestGitVersion(t *testing.T) {
	for out, want := range map[string]bool{
		"git version 2.33.0\n":                    true,
		"git version 2.50.1 (Apple Git-155)\n":    true,
		"git version 2.47.0.windows.1\r\n":        true,
		"git version 2.33.GIT\n":                  true,
		"git version 2.34\n":                      true,
		"git version 3.0.0\n":                     true,
		"git version 2.32.7\n":                    false,
		"git version 2.31.1 (Apple Git-130)\n":    false,
		"git version 2.9.5\n":                     false,
		"git version 1.99.0\n":                    false,
		"":                                        false,
		"git version \n":                          false,
		"git version unknown\n":                   false,
		"git version 2\n":                         false,
		"git version 2.x33\n":                     false,
		"git version 2.40x\n":                     false,
		"git version -2.40.0\n":                   false,
		"hub 2.40.0\n":                            false,
		"hello\ngit version 2.40.0\n":             false,
		"git version 2.99999999999999999999.0\n":  false,
		"git version 99999999999999999999.40.0\n": false,
	} {
		if err := checkGitVersion([]byte(out)); (err == nil) != want {
			t.Errorf("%q: %v, want accepted=%t", out, err, want)
		}
	}
}

// A git that would use laissez for the repository itself, but is too old to
// pass the settings on to submodules, or does not say how old it is.
func TestCommandDoesNotStartWithAnOldGit(t *testing.T) {
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	for name, answer := range map[string]string{
		"old": "echo git version 2.32.0", "unreadable": "echo git version unknown",
		"failing": "echo git version 2.50.0; exit 1",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "echo started")
			bin := t.TempDir()
			script := "#!/bin/sh\ncase $1 in version) " + answer +
				"; exit;; esac\nexec '" + real + "' \"$@\"\n"
			//nolint:gosec // a test program has to be executable
			if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			_, err := Run(t.Context(), f.opts)
			if err == nil || !strings.Contains(err.Error(), "git 2.33 or later is needed") {
				t.Errorf("err %v", err)
			}
			if f.stdout.Len() != 0 || f.fake.revoked != 1 {
				t.Errorf("stdout %q, token revoked %d times", f.stdout.String(), f.fake.revoked)
			}
		})
	}
}

func TestCommandDoesNotStartIfGitCannotBeChecked(t *testing.T) {
	f := newFixture(t, "echo started")
	t.Setenv("PATH", t.TempDir())
	f.opts.Command[0] = "/bin/sh"
	_, err := Run(t.Context(), f.opts)
	if !errors.Is(err, exec.ErrNotFound) || f.stdout.Len() != 0 {
		t.Fatalf("err %v, stdout %q", err, f.stdout.String())
	}
}

func TestCancelledBeforeStart(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := newFixture(t, "echo started")
	if _, err := runCommand(ctx, f.opts, f.opts.Environ); err == nil || f.stdout.Len() != 0 {
		t.Fatalf("err %v, stdout %q", err, f.stdout.String())
	}
}

func TestIssuedKeepsEveryLiveToken(t *testing.T) {
	var i issued
	i.add(github.Token{Value: "expired", ExpiresAt: time.Now().Add(-time.Minute)})
	i.add(github.Token{Value: "old", ExpiresAt: time.Now().Add(time.Minute)})
	i.add(github.Token{Value: "new", ExpiresAt: time.Now().Add(time.Hour)})
	if len(i.tokens) != 2 || i.tokens[0].Value != "old" {
		t.Fatalf("%d tokens kept, want old and new", len(i.tokens))
	}
}

// The command ends while the proxy is still renewing the token.
func TestTokenMintedAtExitIsRevoked(t *testing.T) {
	f := newFixture(t, `
		git ls-remote https://github.com/acme/app.git >/dev/null 2>&1 &
		while [ ! -e "$WORK/minting" ]; do sleep 0.05; done`)
	// Inside the renewal margin, so every request mints.
	f.fake.lifetime = time.Minute
	work := filepath.Dir(f.opts.PrivateKeyFile)
	f.fake.onMint = func(n int) {
		if n == 2 {
			_ = os.WriteFile(filepath.Join(work, "minting"), nil, 0o600)
			time.Sleep(500 * time.Millisecond)
		}
	}
	f.run(t)
	f.fake.mu.Lock()
	defer f.fake.mu.Unlock()
	if f.fake.mints != 2 || f.fake.revoked != f.fake.mints {
		t.Fatalf("%d tokens minted, %d revoked", f.fake.mints, f.fake.revoked)
	}
}

func TestNewScopeAlwaysReadsContents(t *testing.T) {
	for allow, want := range map[string]string{
		"issues=write": "contents=read,issues=write", "contents=write": "contents=write",
	} {
		s, err := NewScope([]string{"acme/app"}, []string{allow})
		if err != nil || s.PermissionList() != want {
			t.Errorf("--allow %s: %s, %v; want %s", allow, s.PermissionList(), err, want)
		}
	}
}

// main cancels its context on Ctrl-C. A command that carries on after it,
// such as a shell, must still reach GitHub.
func TestBrokerOutlivesCancellation(t *testing.T) {
	f := newFixture(t, `
		touch "$WORK/started"
		while [ ! -e "$WORK/cancelled" ]; do sleep 0.05; done
		git ls-remote https://github.com/acme/app.git && echo reached`)
	work := filepath.Dir(f.opts.PrivateKeyFile)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(filepath.Join(work, "started")); err == nil {
				cancel()
			}
			time.Sleep(10 * time.Millisecond)
		}
		_ = os.WriteFile(filepath.Join(work, "cancelled"), nil, 0o600)
	}()
	code, err := Run(ctx, f.opts)
	if err != nil || code != 0 || f.stdout.String() != "reached\n" {
		t.Fatalf("exit %d, err %v, stdout %q\n%s", code, err, f.stdout.String(), f.stderr.String())
	}
	if f.fake.revoked != 1 {
		t.Errorf("token revoked %d times, want 1", f.fake.revoked)
	}
}

func TestSignalsReachTheCommand(t *testing.T) {
	for name, s := range map[string]syscall.Signal{
		"TERM": syscall.SIGTERM, "HUP": syscall.SIGHUP,
	} {
		t.Run(name, func(t *testing.T) {
			if signal.Ignored(s) {
				t.Skip("the tests run with the signal ignored")
			}
			f := newFixture(t, `
				trap 'exit 7' `+name+`
				touch "$WORK/started"
				for i in $(seq 100); do sleep 0.05; done`)
			started := filepath.Join(filepath.Dir(f.opts.PrivateKeyFile), "started")
			go func() {
				if waitForFile(t.Context(), started) {
					_ = syscall.Kill(os.Getpid(), s)
				}
			}()
			if code := f.run(t); code != 7 || f.fake.revoked != 1 {
				t.Errorf("exit %d, token revoked %d times; want 7 and 1", code, f.fake.revoked)
			}
		})
	}
}

// Started by nohup, laissez has to ignore the hangup, during setup and while
// the command runs. Only a new process can inherit the ignored signal.
func TestNohupIsKept(t *testing.T) {
	const inChild = "LAISSEZ_TEST_NOHUP"
	if os.Getenv(inChild) != "" {
		f := newFixture(t, `
			touch "$WORK/started"
			while [ ! -e "$WORK/hungup" ]; do sleep 0.05; done
			echo survived`)
		hangup := func() {
			_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
			time.Sleep(200 * time.Millisecond)
		}
		f.fake.onLookup = hangup
		work := filepath.Dir(f.opts.PrivateKeyFile)
		go func() {
			waitForFile(t.Context(), filepath.Join(work, "started"))
			hangup()
			_ = os.WriteFile(filepath.Join(work, "hungup"), nil, 0o600)
		}()
		if code := f.run(t); code != 0 || f.stdout.String() != "survived\n" {
			t.Fatalf("exit %d, stdout %q", code, f.stdout.String())
		}
		return
	}
	//nolint:gosec // this test binary
	cmd := exec.CommandContext(t.Context(), "sh", "-c", `trap "" HUP; exec "$0" "$@"`,
		os.Args[0], "-test.run=^TestNohupIsKept$")
	cmd.Env = append(os.Environ(), inChild+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// waitForFile reports whether path came to exist before ctx was done.
func waitForFile(ctx context.Context, path string) bool {
	for ctx.Err() == nil {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func TestHangupDuringSetupStopsCleanly(t *testing.T) {
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("the tests run with SIGHUP ignored")
	}
	f := newFixture(t, "echo started")
	f.fake.onLookup = func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := Run(t.Context(), f.opts); err == nil || f.stdout.Len() != 0 {
		t.Fatalf("err %v, stdout %q", err, f.stdout.String())
	}
}
