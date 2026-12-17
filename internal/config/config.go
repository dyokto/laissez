// Package config loads and validates the laissez configuration file.
//
// The file is TOML v1.0.0 (https://toml.io/en/v1.0.0). Unknown keys are
// errors, every reference is checked, and a configuration that fails any
// check is rejected as a whole.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/BurntSushi/toml"
)

// fileSizeMax bounds the configuration file. A policy file larger than this
// is a mistake, not a configuration.
const fileSizeMax = 1 << 20

// ErrInvalid is wrapped by every validation error.
var ErrInvalid = errors.New("invalid configuration")

// Config is the whole configuration file.
type Config struct {
	Proxy           Proxy           `toml:"proxy"`
	CA              CA              `toml:"ca"`
	Audit           Audit           `toml:"audit"`
	Upstream        Upstream        `toml:"upstream"`
	JWTSVID         JWTSVID         `toml:"jwt_svid"`
	TrustDomains    []TrustDomain   `toml:"trust_domain"`
	LocalIdentities []LocalIdentity `toml:"local_identity"`
	GitHub          *GitHub         `toml:"github"`
	AWS             *AWS            `toml:"aws"`
	PDP             *PDP            `toml:"pdp"`
	Agents          []Agent         `toml:"agent"`
}

// Proxy configures the listeners agents connect to.
type Proxy struct {
	// Listen is the TCP address of the forward proxy.
	Listen string `toml:"listen"`
	// TLSCertFile and TLSKeyFile make the TCP listener TLS, which enables
	// X509-SVID client authentication. Without them Listen must be loopback.
	TLSCertFile string `toml:"tls_cert_file"`
	TLSKeyFile  string `toml:"tls_key_file"`
	// UnixSocket is an optional Unix socket listener authenticated by
	// peer credentials.
	UnixSocket string `toml:"unix_socket"`
}

// CA configures the in-memory interception CA.
type CA struct {
	// CertFile is where the CA certificate (never the key) is written for
	// agents to trust.
	CertFile string `toml:"cert_file"`
}

// Audit configures the audit log.
type Audit struct {
	// File is the JSONL audit log path, or "-" for standard output.
	File string `toml:"file"`
}

// Upstream configures how laissez connects to real destinations.
type Upstream struct {
	// CAFile replaces the system roots for upstream TLS verification.
	CAFile string `toml:"ca_file"`
	// Resolve pins host:port to a dial address, like curl --resolve. The
	// TLS server name stays the policy host, so verification still applies.
	Resolve []Resolve `toml:"resolve"`
}

// Resolve is one dial override.
type Resolve struct {
	Host    string `toml:"host"`
	Address string `toml:"address"`
}

// JWTSVID configures JWT-SVID validation.
type JWTSVID struct {
	// Audience is the value laissez requires in the aud claim.
	Audience string `toml:"audience"`
}

// TrustDomain is one SPIFFE trust domain and its bundles.
type TrustDomain struct {
	Name           string `toml:"name"`
	X509BundleFile string `toml:"x509_bundle_file"`
	JWTBundleFile  string `toml:"jwt_bundle_file"`
}

// LocalIdentity maps a Unix peer (uid, optionally executable) to a SPIFFE ID.
type LocalIdentity struct {
	UID      *int64 `toml:"uid"`
	Exe      string `toml:"exe"`
	SPIFFEID string `toml:"spiffe_id"`
}

// GitHub configures the GitHub App laissez mints installation tokens with.
type GitHub struct {
	AppID          string `toml:"app_id"`
	PrivateKeyFile string `toml:"private_key_file"`
	APIBaseURL     string `toml:"api_base_url"`
	APIHost        string `toml:"api_host"`
	GitHost        string `toml:"git_host"`
}

// AWS configures STS and the container credentials endpoint.
type AWS struct {
	Region            string `toml:"region"`
	STSEndpoint       string `toml:"sts_endpoint"`
	CredentialsListen string `toml:"credentials_listen"`
}

// PDP is an OpenID AuthZEN 1.0 Policy Decision Point that must also allow
// every CONNECT.
type PDP struct {
	// Endpoint is the Access Evaluation endpoint (AuthZEN 1.0 §10.1), for
	// example https://pdp.example/access/v1/evaluation.
	Endpoint string `toml:"endpoint"`
	// CAFile replaces the system roots for the PDP's certificate.
	CAFile string `toml:"ca_file"`
	// ClientCertFile and ClientKeyFile authenticate laissez to the PDP
	// with mutual TLS.
	ClientCertFile string `toml:"client_cert_file"`
	ClientKeyFile  string `toml:"client_key_file"`
	// TimeoutMS bounds one evaluation. Default 1000.
	TimeoutMS int `toml:"timeout_ms"`
}

// Agent is the policy for one SPIFFE ID.
type Agent struct {
	SPIFFEID   string       `toml:"spiffe_id"`
	AllowHosts []string     `toml:"allow_hosts"`
	GitHub     *AgentGitHub `toml:"github"`
	AWS        *AgentAWS    `toml:"aws"`
}

// AgentGitHub is the installation token scope for one agent.
type AgentGitHub struct {
	InstallationID int64             `toml:"installation_id"`
	Repositories   []string          `toml:"repositories"`
	Permissions    map[string]string `toml:"permissions"`
}

// AgentAWS is the role and session policy for one agent.
type AgentAWS struct {
	RoleARN       string `toml:"role_arn"`
	SessionPolicy string `toml:"session_policy"`
	// Auth is "jwt-svid" (the token file holds a JWT-SVID) or "token-file"
	// (laissez writes a random token to TokenFile at start).
	Auth      string `toml:"auth"`
	TokenFile string `toml:"token_file"`
}

// Load reads, parses and validates the file at path. Relative file paths in
// the configuration are resolved against the directory of path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path) //nolint:gosec // the operator names the config file
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, fileSizeMax+1))
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, err
	}
	cfg.resolvePaths(filepath.Dir(path))
	return cfg, nil
}

// Parse parses and validates a configuration. It does not touch the
// file system.
func Parse(data []byte) (*Config, error) {
	if len(data) > fileSizeMax {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, fileSizeMax)
	}
	var cfg Config
	md, err := toml.NewDecoder(bytes.NewReader(data)).Decode(&cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return nil, fmt.Errorf("%w: unknown key %q", ErrInvalid, undecoded[0].String())
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.GitHub != nil {
		if c.GitHub.APIBaseURL == "" {
			c.GitHub.APIBaseURL = "https://api.github.com"
		}
		if c.GitHub.APIHost == "" {
			c.GitHub.APIHost = "api.github.com"
		}
		if c.GitHub.GitHost == "" {
			c.GitHub.GitHost = "github.com"
		}
	}
	if c.PDP != nil && c.PDP.TimeoutMS == 0 {
		c.PDP.TimeoutMS = pdpTimeoutDefault
	}
	if c.AWS != nil && c.AWS.STSEndpoint == "" && c.AWS.Region != "" {
		c.AWS.STSEndpoint = "https://sts." + c.AWS.Region + ".amazonaws.com"
	}
	for i := range c.Agents {
		if a := c.Agents[i].AWS; a != nil && a.Auth == "" {
			a.Auth = "jwt-svid"
		}
	}
}

func (c *Config) resolvePaths(dir string) {
	abs := func(p *string) {
		if *p != "" && *p != "-" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	abs(&c.Proxy.TLSCertFile)
	abs(&c.Proxy.TLSKeyFile)
	abs(&c.Proxy.UnixSocket)
	abs(&c.CA.CertFile)
	abs(&c.Audit.File)
	abs(&c.Upstream.CAFile)
	for i := range c.TrustDomains {
		abs(&c.TrustDomains[i].X509BundleFile)
		abs(&c.TrustDomains[i].JWTBundleFile)
	}
	if c.GitHub != nil {
		abs(&c.GitHub.PrivateKeyFile)
	}
	if c.PDP != nil {
		abs(&c.PDP.CAFile)
		abs(&c.PDP.ClientCertFile)
		abs(&c.PDP.ClientKeyFile)
	}
	for i := range c.Agents {
		if a := c.Agents[i].AWS; a != nil {
			abs(&a.TokenFile)
		}
	}
}
