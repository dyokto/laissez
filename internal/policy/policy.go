// Package policy decides, for an authenticated SPIFFE ID and a destination,
// whether the connection is allowed and which credential, if any, laissez
// injects. Anything the policy does not name is denied.
package policy

import (
	"fmt"
	"maps"
	"slices"

	"github.com/dyokto/laissez/internal/config"
	"github.com/dyokto/laissez/internal/destination"
	"github.com/dyokto/laissez/internal/spiffeid"
)

// Kind says how laissez handles an allowed destination.
type Kind uint8

const (
	// KindDeny is the zero value: nothing is allowed.
	KindDeny Kind = iota
	// KindTunnel splices bytes to the destination; no credential is injected.
	KindTunnel
	// KindGitHubAPI terminates TLS and injects a GitHub installation token
	// as a bearer token.
	KindGitHubAPI
	// KindGitHubGit terminates TLS and injects a GitHub installation token
	// as HTTP Basic credentials for git smart HTTP.
	KindGitHubGit
)

// String names the kind for logs and audit records.
func (k Kind) String() string {
	switch k {
	case KindTunnel:
		return "tunnel"
	case KindGitHubAPI:
		return "github-api"
	case KindGitHubGit:
		return "github-git"
	default:
		return "deny"
	}
}

// GitHubScope is the scope of one installation token.
type GitHubScope struct {
	InstallationID int64
	// Repositories is sorted.
	Repositories []string
	Permissions  map[string]string
}

// AWSScope is the role and inline session policy for one agent.
type AWSScope struct {
	RoleARN       string
	SessionPolicy string
}

// Agent is the compiled policy of one SPIFFE ID.
type Agent struct {
	ID      spiffeid.ID
	tunnels map[destination.Destination]bool
	GitHub  *GitHubScope
	AWS     *AWSScope
}

// Route is the decision for one destination.
type Route struct {
	Kind   Kind
	GitHub *GitHubScope
}

// Policy is the compiled policy. It is immutable after New.
type Policy struct {
	agents    map[string]*Agent
	githubAPI destination.Destination
	githubGit destination.Destination
}

// New compiles a validated configuration.
func New(cfg *config.Config) (*Policy, error) {
	p := &Policy{agents: make(map[string]*Agent, len(cfg.Agents))}
	if cfg.GitHub != nil {
		p.githubAPI = destination.Destination{Host: cfg.GitHub.APIHost, Port: 443}
		p.githubGit = destination.Destination{Host: cfg.GitHub.GitHost, Port: 443}
	}
	for _, a := range cfg.Agents {
		agent, err := compileAgent(a)
		if err != nil {
			return nil, err
		}
		p.agents[agent.ID.String()] = agent
	}
	return p, nil
}

func compileAgent(a config.Agent) (*Agent, error) {
	id, err := spiffeid.Parse(a.SPIFFEID)
	if err != nil {
		return nil, fmt.Errorf("agent %q: %w", a.SPIFFEID, err)
	}
	agent := &Agent{ID: id, tunnels: make(map[destination.Destination]bool, len(a.AllowHosts))}
	for _, h := range a.AllowHosts {
		d, err := destination.ParseHostPort(h)
		if err != nil {
			return nil, fmt.Errorf("agent %q: %w", a.SPIFFEID, err)
		}
		agent.tunnels[d] = true
	}
	if g := a.GitHub; g != nil {
		repositories := slices.Clone(g.Repositories)
		slices.Sort(repositories)
		agent.GitHub = &GitHubScope{
			InstallationID: g.InstallationID,
			Repositories:   slices.Compact(repositories),
			Permissions:    maps.Clone(g.Permissions),
		}
	}
	if w := a.AWS; w != nil {
		agent.AWS = &AWSScope{RoleARN: w.RoleARN, SessionPolicy: w.SessionPolicy}
	}
	return agent, nil
}

// GitHubAPI is the destination the GitHub API credential is for.
func (p *Policy) GitHubAPI() destination.Destination { return p.githubAPI }

// Agent returns the policy for id, or nil if id has none.
func (p *Policy) Agent(id spiffeid.ID) *Agent {
	if id.IsZero() {
		return nil
	}
	return p.agents[id.String()]
}

// Route decides what happens to a CONNECT from id to d.
func (p *Policy) Route(id spiffeid.ID, d destination.Destination) Route {
	agent := p.Agent(id)
	if agent == nil {
		return Route{Kind: KindDeny}
	}
	if agent.GitHub != nil {
		if d == p.githubAPI {
			return Route{Kind: KindGitHubAPI, GitHub: agent.GitHub}
		}
		if d == p.githubGit {
			return Route{Kind: KindGitHubGit, GitHub: agent.GitHub}
		}
	}
	if agent.tunnels[d] {
		return Route{Kind: KindTunnel}
	}
	return Route{Kind: KindDeny}
}

// InterceptHosts returns the host names laissez terminates TLS for. The
// interception CA is name-constrained to exactly these.
func (p *Policy) InterceptHosts() []string {
	for _, a := range p.agents {
		if a.GitHub != nil {
			return []string{p.githubAPI.Host, p.githubGit.Host}
		}
	}
	return nil
}
