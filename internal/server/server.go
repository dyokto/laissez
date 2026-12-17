// Package server builds laissez from a configuration and runs its
// listeners.
package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dyokto/laissez/internal/audit"
	"github.com/dyokto/laissez/internal/aws"
	"github.com/dyokto/laissez/internal/ca"
	"github.com/dyokto/laissez/internal/config"
	"github.com/dyokto/laissez/internal/github"
	"github.com/dyokto/laissez/internal/identity"
	"github.com/dyokto/laissez/internal/pdp"
	"github.com/dyokto/laissez/internal/policy"
	"github.com/dyokto/laissez/internal/proxy"
	"github.com/dyokto/laissez/internal/spiffeid"
)

const (
	// shutdownTimeout bounds graceful shutdown.
	shutdownTimeout = 10 * time.Second
	// staticTokenBytes is the entropy of a token-file agent credential.
	staticTokenBytes = 32
	// readHeaderTimeout bounds reading request headers on every listener.
	readHeaderTimeout = 10 * time.Second
	// headerBytesMax bounds request headers on every listener.
	headerBytesMax = 64 << 10
)

// Environment is what laissez reads from outside the configuration file.
type Environment struct {
	// AWS holds the broker's own AWS credentials, used only to sign
	// AssumeRole calls.
	AWS aws.Credentials
	Now func() time.Time
	Log *slog.Logger
	// AuditWriter receives audit records when audit.file is "-".
	AuditWriter io.Writer
	// Reload, if not nil, makes laissez re-read its trust bundle files
	// each time it delivers (SIGHUP).
	Reload <-chan os.Signal
}

// Server is a configured, not yet running, laissez.
type Server struct {
	cfg         *config.Config
	env         Environment
	proxy       *proxy.Proxy
	credentials http.Handler
	auditFile   *os.File
	tlsConfig   *tls.Config
	bundles     *identity.Refresher
}

// New builds a Server. It writes the CA certificate and any token files,
// and opens the audit log; nothing listens yet.
func New(cfg *config.Config, env Environment) (*Server, error) {
	s := &Server{cfg: cfg, env: env}
	verifier := identity.NewVerifier(nil, cfg.JWTSVID.Audience, env.Now)
	bundles, err := loadBundles(cfg, verifier, env.Log)
	if err != nil {
		return nil, err
	}
	s.bundles = bundles
	pol, err := policy.New(cfg)
	if err != nil {
		return nil, err
	}
	upstream, err := loadUpstream(cfg)
	if err != nil {
		return nil, err
	}
	auditLog, err := s.openAudit()
	if err != nil {
		return nil, err
	}
	authority, err := s.writeCA(pol)
	if err != nil {
		return nil, s.closeOnError(err)
	}
	githubClient, err := loadGitHub(cfg, upstream, env.Now)
	if err != nil {
		return nil, s.closeOnError(err)
	}
	local, err := loadLocal(cfg)
	if err != nil {
		return nil, s.closeOnError(err)
	}
	decisions, err := loadPDP(cfg)
	if err != nil {
		return nil, s.closeOnError(err)
	}
	s.proxy = proxy.New(proxy.Options{
		Verifier: verifier, Local: local, Policy: pol, PDP: decisions, CA: authority,
		GitHub: githubClient, Upstream: upstream, Audit: auditLog, Log: env.Log, Now: env.Now,
	})
	if cfg.AWS != nil {
		authenticate, err := s.awsAuthenticator(verifier)
		if err != nil {
			return nil, s.closeOnError(err)
		}
		sts := aws.NewSTS(cfg.AWS.STSEndpoint, cfg.AWS.Region, env.AWS, upstream.Client(), env.Now)
		s.credentials = aws.NewCredentialServer(sts, cfg.AWS.STSEndpoint, pol, auditLog,
			env.Log, env.Now, authenticate)
	}
	if cfg.Proxy.TLSCertFile != "" {
		s.tlsConfig, err = proxyTLSConfig(cfg, verifier)
		if err != nil {
			return nil, s.closeOnError(err)
		}
	}
	return s, nil
}

func (s *Server) closeOnError(err error) error {
	if s.auditFile != nil {
		_ = s.auditFile.Close()
	}
	return err
}

func loadBundles(cfg *config.Config, verifier *identity.Verifier,
	log *slog.Logger) (*identity.Refresher, error) {
	files := make([]identity.BundleFiles, 0, len(cfg.TrustDomains))
	for _, td := range cfg.TrustDomains {
		files = append(files, identity.BundleFiles{
			TrustDomain: td.Name, X509File: td.X509BundleFile, JWTFile: td.JWTBundleFile,
		})
	}
	return identity.LoadBundles(verifier, files, log)
}

func loadLocal(cfg *config.Config) (*identity.LocalMapper, error) {
	if len(cfg.LocalIdentities) == 0 {
		return nil, nil
	}
	entries := make([]identity.LocalIdentity, 0, len(cfg.LocalIdentities))
	for _, l := range cfg.LocalIdentities {
		// config.validate checked both; check again where they are consumed.
		id, err := spiffeid.Parse(l.SPIFFEID)
		if err != nil {
			return nil, err
		}
		if *l.UID < 0 || *l.UID > math.MaxUint32 {
			return nil, fmt.Errorf("local_identity uid %d out of range", *l.UID)
		}
		entries = append(entries, identity.LocalIdentity{UID: uint32(*l.UID), Exe: l.Exe, ID: id})
	}
	return identity.NewLocalMapper(entries), nil
}

func loadUpstream(cfg *config.Config) (*proxy.Upstream, error) {
	u := &proxy.Upstream{Resolve: map[string]string{}}
	for _, r := range cfg.Upstream.Resolve {
		u.Resolve[strings.ToLower(r.Host)] = r.Address
	}
	if cfg.Upstream.CAFile != "" {
		roots, err := identity.LoadX509Roots(cfg.Upstream.CAFile)
		if err != nil {
			return nil, fmt.Errorf("upstream.ca_file: %w", err)
		}
		u.Roots = roots
	}
	return u, nil
}

func loadGitHub(cfg *config.Config, upstream *proxy.Upstream,
	now func() time.Time) (*github.Client, error) {
	if cfg.GitHub == nil {
		return nil, nil
	}
	data, err := os.ReadFile(cfg.GitHub.PrivateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("github.private_key_file: %w", err)
	}
	key, err := github.ParsePrivateKey(data)
	if err != nil {
		return nil, err
	}
	return github.NewClient(cfg.GitHub.AppID, key, cfg.GitHub.APIBaseURL, upstream.Client(),
		now), nil
}

func loadPDP(cfg *config.Config) (*pdp.Client, error) {
	if cfg.PDP == nil {
		return nil, nil
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.PDP.CAFile != "" {
		roots, err := identity.LoadX509Roots(cfg.PDP.CAFile)
		if err != nil {
			return nil, fmt.Errorf("pdp.ca_file: %w", err)
		}
		tlsConfig.RootCAs = roots
	}
	if cfg.PDP.ClientCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.PDP.ClientCertFile, cfg.PDP.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("pdp client key pair: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	timeout := time.Duration(cfg.PDP.TimeoutMS) * time.Millisecond
	return pdp.New(cfg.PDP.Endpoint, tlsConfig, timeout), nil
}

func (s *Server) openAudit() (*audit.Logger, error) {
	if s.cfg.Audit.File == "-" {
		return audit.New(s.env.AuditWriter, s.env.Now), nil
	}
	f, err := os.OpenFile(s.cfg.Audit.File, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit.file: %w", err)
	}
	s.auditFile = f
	return audit.New(f, s.env.Now), nil
}

// writeCA creates the interception CA and writes its certificate. The key
// stays in memory.
func (s *Server) writeCA(pol *policy.Policy) (*ca.Authority, error) {
	hosts := pol.InterceptHosts()
	if len(hosts) == 0 {
		return nil, nil
	}
	authority, err := ca.New(hosts, s.env.Now)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(s.cfg.CA.CertFile, authority.CertPEM(), 0o644); err != nil {
		return nil, fmt.Errorf("ca.cert_file: %w", err)
	}
	return authority, nil
}

// awsAuthenticator maps the container endpoint's Authorization header to
// an identity: a token-file agent's token (compared in constant time), or
// a JWT-SVID.
func (s *Server) awsAuthenticator(verifier *identity.Verifier) (
	func(string) (identity.Identity, error), error) {
	type static struct {
		digest [sha256.Size]byte
		id     spiffeid.ID
	}
	var tokens []static
	for _, a := range s.cfg.Agents {
		if a.AWS == nil || a.AWS.Auth != "token-file" {
			continue
		}
		token, err := newStaticToken(a.AWS.TokenFile)
		if err != nil {
			return nil, err
		}
		id, _ := spiffeid.Parse(a.SPIFFEID)
		tokens = append(tokens, static{digest: sha256.Sum256([]byte(token)), id: id})
	}
	return func(header string) (identity.Identity, error) {
		value := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		digest := sha256.Sum256([]byte(value))
		var match spiffeid.ID
		for _, t := range tokens {
			// Compare every token so timing does not depend on which matched.
			if subtle.ConstantTimeCompare(digest[:], t.digest[:]) == 1 {
				match = t.id
			}
		}
		if !match.IsZero() {
			return identity.Identity{ID: match, Method: identity.MethodTokenFile}, nil
		}
		if strings.Count(value, ".") == 2 {
			return verifier.VerifyJWTSVID(value)
		}
		return identity.Identity{}, identity.ErrUnauthenticated
	}, nil
}

// newStaticToken writes a fresh random token to path, mode 0600. Each start
// replaces the previous token.
func newStaticToken(path string) (string, error) {
	raw := make([]byte, staticTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	token := hex.EncodeToString(raw)
	if err := writeFileAtomic(path, []byte(token), 0o600); err != nil {
		return "", fmt.Errorf("aws.token_file: %w", err)
	}
	return token, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".laissez-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// proxyTLSConfig requests, but does not require, a client certificate:
// agents without one may authenticate with a JWT-SVID instead. A
// certificate that is presented must verify as an X509-SVID or the
// handshake fails.
func proxyTLSConfig(cfg *config.Config, verifier *identity.Verifier) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.Proxy.TLSCertFile, cfg.Proxy.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("proxy TLS key pair: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
		ClientAuth:   tls.RequestClientCert,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return nil
			}
			_, err := verifier.VerifyX509SVID(state.PeerCertificates)
			return err
		},
	}, nil
}
