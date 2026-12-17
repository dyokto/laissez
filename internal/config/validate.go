package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/dyokto/laissez/internal/destination"
	"github.com/dyokto/laissez/internal/spiffeid"
)

const (
	// agentCountMax bounds the policy size, and with it every per-agent cache.
	agentCountMax = 1024
	// listLengthMax bounds every list inside one agent entry.
	listLengthMax = 256
	// sessionPolicyLengthMax is the STS limit on the plain-text inline session
	// policy (AWS STS API Reference, AssumeRole, request parameter Policy).
	sessionPolicyLengthMax = 2048
	// pdpTimeoutDefault and pdpTimeoutMax bound one PDP evaluation, in
	// milliseconds. Every CONNECT waits for it.
	pdpTimeoutDefault = 1000
	pdpTimeoutMax     = 30000
)

var (
	// GitHub permission names are lower snake case ("contents",
	// "pull_requests"); levels are "read", "write" and "admin" (GitHub REST
	// API, "Create an installation access token for an app").
	githubPermissionName = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)
	githubRepositoryName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	// IAM role ARN, partition aws / aws-cn / aws-us-gov.
	roleARN = regexp.MustCompile(`^arn:aws(-cn|-us-gov)?:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$`)
)

func (c *Config) validate() error {
	if err := c.validateProxy(); err != nil {
		return err
	}
	if c.CA.CertFile == "" {
		return invalid("ca.cert_file is required")
	}
	if c.Audit.File == "" {
		return invalid("audit.file is required")
	}
	if err := c.validateUpstream(); err != nil {
		return err
	}
	trustDomains, err := c.validateTrustDomains()
	if err != nil {
		return err
	}
	if err := c.validateGitHub(); err != nil {
		return err
	}
	if err := c.validateAWS(); err != nil {
		return err
	}
	if err := c.validatePDP(); err != nil {
		return err
	}
	agents, err := c.validateAgents(trustDomains)
	if err != nil {
		return err
	}
	return c.validateLocalIdentities(agents)
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}

func (c *Config) validateProxy() error {
	if c.Proxy.Listen == "" {
		return invalid("proxy.listen is required")
	}
	if (c.Proxy.TLSCertFile == "") != (c.Proxy.TLSKeyFile == "") {
		return invalid("proxy.tls_cert_file and proxy.tls_key_file go together")
	}
	if c.Proxy.TLSCertFile == "" && !isLoopback(c.Proxy.Listen) {
		return invalid("proxy.listen must be a loopback address without TLS")
	}
	if c.Proxy.TLSCertFile != "" {
		if _, _, err := net.SplitHostPort(c.Proxy.Listen); err != nil {
			return invalid("proxy.listen: %v", err)
		}
	}
	return nil
}

// isLoopback reports whether addr is host:port with a loopback IP host.
// "localhost" is not accepted: it is a name, and names resolve.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

func (c *Config) validateUpstream() error {
	if len(c.Upstream.Resolve) > listLengthMax {
		return invalid("too many upstream.resolve entries")
	}
	seen := map[string]bool{}
	for _, r := range c.Upstream.Resolve {
		d, err := destination.ParseConnectTarget(r.Host)
		if err != nil {
			return invalid("upstream.resolve host %q: %v", r.Host, err)
		}
		if seen[d.String()] {
			return invalid("upstream.resolve host %q repeated", r.Host)
		}
		seen[d.String()] = true
		if _, _, err := net.SplitHostPort(r.Address); err != nil {
			return invalid("upstream.resolve address %q: %v", r.Address, err)
		}
	}
	return nil
}

func (c *Config) validateTrustDomains() (map[string]bool, error) {
	if len(c.TrustDomains) == 0 {
		return nil, invalid("at least one [[trust_domain]] is required")
	}
	if len(c.TrustDomains) > listLengthMax {
		return nil, invalid("too many trust domains")
	}
	names := map[string]bool{}
	hasJWT := false
	for _, td := range c.TrustDomains {
		if err := spiffeid.ValidateTrustDomain(td.Name); err != nil {
			return nil, invalid("trust_domain %q: %v", td.Name, err)
		}
		if names[td.Name] {
			return nil, invalid("trust_domain %q repeated", td.Name)
		}
		names[td.Name] = true
		if td.X509BundleFile == "" && td.JWTBundleFile == "" {
			return nil, invalid("trust_domain %q has no bundle file", td.Name)
		}
		hasJWT = hasJWT || td.JWTBundleFile != ""
	}
	if hasJWT && c.JWTSVID.Audience == "" {
		return nil, invalid("jwt_svid.audience is required when a jwt_bundle_file is set")
	}
	return names, nil
}

func (c *Config) validateGitHub() error {
	g := c.GitHub
	if g == nil {
		return nil
	}
	if g.AppID == "" {
		return invalid("github.app_id is required")
	}
	if g.PrivateKeyFile == "" {
		return invalid("github.private_key_file is required")
	}
	if err := requireHTTPS("github.api_base_url", g.APIBaseURL); err != nil {
		return err
	}
	for _, h := range []string{g.APIHost, g.GitHost} {
		if _, err := destination.ParseHost(h); err != nil {
			return invalid("github host %q: %v", h, err)
		}
	}
	if strings.EqualFold(g.APIHost, g.GitHost) {
		return invalid("github.api_host and github.git_host must differ")
	}
	return nil
}

func (c *Config) validateAWS() error {
	a := c.AWS
	if a == nil {
		return nil
	}
	if a.Region == "" {
		return invalid("aws.region is required")
	}
	if err := requireHTTPS("aws.sts_endpoint", a.STSEndpoint); err != nil {
		return err
	}
	// The SDKs only accept a plain-http full URI on loopback (AWS SDKs and
	// Tools Reference Guide, "Container credential provider").
	if !isLoopback(a.CredentialsListen) {
		return invalid("aws.credentials_listen must be a loopback address")
	}
	return nil
}

func (c *Config) validatePDP() error {
	p := c.PDP
	if p == nil {
		return nil
	}
	// AuthZEN 1.0 §11.1: the PEP-PDP connection must be protected; this
	// binding is HTTPS (§10).
	if err := requireHTTPS("pdp.endpoint", p.Endpoint); err != nil {
		return err
	}
	if (p.ClientCertFile == "") != (p.ClientKeyFile == "") {
		return invalid("pdp.client_cert_file and pdp.client_key_file go together")
	}
	if p.TimeoutMS < 1 || p.TimeoutMS > pdpTimeoutMax {
		return invalid("pdp.timeout_ms must be between 1 and %d", pdpTimeoutMax)
	}
	return nil
}

func requireHTTPS(key, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return invalid("%s: %v", key, err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return invalid("%s must be an https URL", key)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return invalid("%s must not have user info, query or fragment", key)
	}
	return nil
}

func (c *Config) validateAgents(trustDomains map[string]bool) (map[string]bool, error) {
	if len(c.Agents) == 0 {
		return nil, invalid("at least one [[agent]] is required")
	}
	if len(c.Agents) > agentCountMax {
		return nil, invalid("more than %d agents", agentCountMax)
	}
	ids := map[string]bool{}
	tokenFiles := map[string]bool{}
	for i := range c.Agents {
		a := &c.Agents[i]
		id, err := spiffeid.Parse(a.SPIFFEID)
		if err != nil {
			return nil, invalid("agent spiffe_id %q: %v", a.SPIFFEID, err)
		}
		if !trustDomains[id.TrustDomain()] {
			return nil, invalid("agent %q: trust domain not configured", a.SPIFFEID)
		}
		if ids[a.SPIFFEID] {
			return nil, invalid("agent %q repeated", a.SPIFFEID)
		}
		ids[a.SPIFFEID] = true
		if err := c.validateAgent(a, tokenFiles); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

func (c *Config) validateAgent(a *Agent, tokenFiles map[string]bool) error {
	if len(a.AllowHosts) > listLengthMax {
		return invalid("agent %q: too many allow_hosts", a.SPIFFEID)
	}
	for _, h := range a.AllowHosts {
		d, err := destination.ParseHostPort(h)
		if err != nil {
			return invalid("agent %q allow_hosts %q: %v", a.SPIFFEID, h, err)
		}
		if c.GitHub != nil && (d.Host == c.GitHub.APIHost || d.Host == c.GitHub.GitHost) {
			return invalid("agent %q: %s is brokered by [github], not allow_hosts",
				a.SPIFFEID, d.Host)
		}
	}
	if a.GitHub != nil {
		if err := c.validateAgentGitHub(a); err != nil {
			return err
		}
	}
	if a.AWS != nil {
		if err := c.validateAgentAWS(a, tokenFiles); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) validateAgentGitHub(a *Agent) error {
	g := a.GitHub
	if c.GitHub == nil {
		return invalid("agent %q: [agent.github] needs a [github] section", a.SPIFFEID)
	}
	if g.InstallationID <= 0 {
		return invalid("agent %q: github.installation_id must be positive", a.SPIFFEID)
	}
	// An empty repository list would mint a token for every repository the
	// installation can see. Least privilege means naming them.
	if len(g.Repositories) == 0 {
		return invalid("agent %q: github.repositories must name at least one", a.SPIFFEID)
	}
	if len(g.Repositories) > listLengthMax {
		return invalid("agent %q: too many github.repositories", a.SPIFFEID)
	}
	for _, r := range g.Repositories {
		if !githubRepositoryName.MatchString(r) {
			return invalid("agent %q: github repository %q", a.SPIFFEID, r)
		}
	}
	if len(g.Permissions) == 0 {
		return invalid("agent %q: github.permissions must name at least one", a.SPIFFEID)
	}
	for name, level := range g.Permissions {
		if !githubPermissionName.MatchString(name) {
			return invalid("agent %q: github permission %q", a.SPIFFEID, name)
		}
		if level != "read" && level != "write" && level != "admin" {
			return invalid("agent %q: github permission %q level %q", a.SPIFFEID, name, level)
		}
	}
	return nil
}

func (c *Config) validateAgentAWS(a *Agent, tokenFiles map[string]bool) error {
	w := a.AWS
	if c.AWS == nil {
		return invalid("agent %q: [agent.aws] needs an [aws] section", a.SPIFFEID)
	}
	if !roleARN.MatchString(w.RoleARN) {
		return invalid("agent %q: aws.role_arn %q", a.SPIFFEID, w.RoleARN)
	}
	if w.SessionPolicy == "" {
		return invalid("agent %q: aws.session_policy is required", a.SPIFFEID)
	}
	if len(w.SessionPolicy) > sessionPolicyLengthMax {
		return invalid("agent %q: aws.session_policy over %d bytes",
			a.SPIFFEID, sessionPolicyLengthMax)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(w.SessionPolicy), &doc); err != nil {
		return invalid("agent %q: aws.session_policy is not a JSON object: %v", a.SPIFFEID, err)
	}
	switch w.Auth {
	case "jwt-svid":
		if w.TokenFile != "" {
			return invalid("agent %q: aws.token_file is only for auth = \"token-file\"",
				a.SPIFFEID)
		}
	case "token-file":
		if w.TokenFile == "" {
			return invalid("agent %q: aws.token_file is required", a.SPIFFEID)
		}
		if tokenFiles[w.TokenFile] {
			return invalid("agent %q: aws.token_file shared with another agent", a.SPIFFEID)
		}
		tokenFiles[w.TokenFile] = true
	default:
		return invalid("agent %q: aws.auth %q is not jwt-svid or token-file", a.SPIFFEID, w.Auth)
	}
	return nil
}

func (c *Config) validateLocalIdentities(agents map[string]bool) error {
	if len(c.LocalIdentities) > 0 && c.Proxy.UnixSocket == "" {
		return invalid("[[local_identity]] needs proxy.unix_socket")
	}
	if len(c.LocalIdentities) > listLengthMax {
		return invalid("too many local identities")
	}
	seen := map[string]bool{}
	for _, l := range c.LocalIdentities {
		if l.UID == nil || *l.UID < 0 || *l.UID > 1<<32-1 {
			return invalid("local_identity uid is required and must be a uint32")
		}
		if l.Exe != "" && !strings.HasPrefix(l.Exe, "/") {
			return invalid("local_identity exe %q must be an absolute path", l.Exe)
		}
		if !agents[l.SPIFFEID] {
			return invalid("local_identity spiffe_id %q has no [[agent]]", l.SPIFFEID)
		}
		key := fmt.Sprintf("%d\x00%s", *l.UID, l.Exe)
		if seen[key] {
			return invalid("local_identity uid %d exe %q repeated", *l.UID, l.Exe)
		}
		seen[key] = true
	}
	return nil
}
