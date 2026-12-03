package policy

import (
	"testing"

	"github.com/dyokto/laissez/internal/config"
	"github.com/dyokto/laissez/internal/destination"
	"github.com/dyokto/laissez/internal/spiffeid"
)

func testPolicy(t *testing.T) *Policy {
	t.Helper()
	cfg := &config.Config{
		GitHub: &config.GitHub{APIHost: "api.github.com", GitHost: "github.com"},
		Agents: []config.Agent{
			{
				SPIFFEID:   "spiffe://example.org/coder",
				AllowHosts: []string{"pypi.org"},
				GitHub: &config.AgentGitHub{
					InstallationID: 1,
					Repositories:   []string{"b", "a", "b"},
					Permissions:    map[string]string{"contents": "read"},
				},
			},
			{SPIFFEID: "spiffe://example.org/reader", AllowHosts: []string{"pypi.org"}},
		},
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustID(t *testing.T, s string) spiffeid.ID {
	t.Helper()
	id, err := spiffeid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRoute(t *testing.T) {
	p := testPolicy(t)
	coder := mustID(t, "spiffe://example.org/coder")
	reader := mustID(t, "spiffe://example.org/reader")
	stranger := mustID(t, "spiffe://example.org/stranger")
	api := destination.Destination{Host: "api.github.com", Port: 443}
	cases := []struct {
		id   spiffeid.ID
		d    destination.Destination
		want Kind
	}{
		{coder, api, KindGitHubAPI},
		{coder, destination.Destination{Host: "github.com", Port: 443}, KindGitHubGit},
		{coder, destination.Destination{Host: "pypi.org", Port: 443}, KindTunnel},
		{coder, destination.Destination{Host: "pypi.org", Port: 80}, KindDeny},
		{coder, destination.Destination{Host: "evil.example", Port: 443}, KindDeny},
		{coder, destination.Destination{Host: "api.github.com", Port: 8443}, KindDeny},
		{reader, api, KindDeny},
		{stranger, destination.Destination{Host: "pypi.org", Port: 443}, KindDeny},
		{spiffeid.ID{}, destination.Destination{Host: "pypi.org", Port: 443}, KindDeny},
	}
	for _, c := range cases {
		r := p.Route(c.id, c.d)
		if r.Kind != c.want {
			t.Errorf("Route(%s, %s) = %s, want %s", c.id, c.d, r.Kind, c.want)
		}
		if c.want == KindDeny && r.GitHub != nil {
			t.Errorf("deny route carries a GitHub scope")
		}
	}
	scope := p.Route(coder, api).GitHub
	if len(scope.Repositories) != 2 || scope.Repositories[0] != "a" {
		t.Fatalf("repositories not sorted and deduplicated: %v", scope.Repositories)
	}
}

func TestInterceptHosts(t *testing.T) {
	hosts := testPolicy(t).InterceptHosts()
	if len(hosts) != 2 {
		t.Fatalf("hosts = %v", hosts)
	}
	empty, err := New(&config.Config{Agents: []config.Agent{{SPIFFEID: "spiffe://a/b"}}})
	if err != nil {
		t.Fatal(err)
	}
	if hosts := empty.InterceptHosts(); hosts != nil {
		t.Fatalf("hosts = %v, want none", hosts)
	}
}
