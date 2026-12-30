// Package identity authenticates agents: X509-SVIDs presented over mTLS,
// JWT-SVIDs presented as a proxy bearer token, and Unix peer credentials.
package identity

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/dyokto/laissez/internal/spiffeid"
)

// bundleFileSizeMax bounds a trust bundle file.
const bundleFileSizeMax = 1 << 20

// ErrUnauthenticated is wrapped by every authentication failure.
var ErrUnauthenticated = errors.New("unauthenticated")

// Method names how an identity was established.
type Method string

const (
	MethodX509SVID Method = "x509-svid"
	MethodJWTSVID  Method = "jwt-svid"
	MethodPeerCred Method = "peercred"
	// MethodTokenFile is the AWS credentials endpoint's per-agent random
	// token, for agents without a JWT-SVID.
	MethodTokenFile Method = "token-file"
	// MethodRunToken is the random token "laissez exec" gives its child. It
	// is worthless once the command ends, so it has no expiry of its own.
	MethodRunToken Method = "run-token"
)

// Identity is an authenticated agent.
type Identity struct {
	ID     spiffeid.ID
	Method Method
	// Expires is when the credential that established the identity stops
	// being valid. Zero means it does not expire (peer credentials, run
	// tokens).
	Expires time.Time
}

// Valid reports whether the identity may still be used at now.
func (i Identity) Valid(now time.Time) bool {
	if i.ID.IsZero() {
		return false
	}
	if i.Expires.IsZero() {
		return i.Method == MethodPeerCred || i.Method == MethodRunToken
	}
	return now.Before(i.Expires)
}

// TrustDomain holds the verification material of one SPIFFE trust domain
// (SPIFFE Trust Domain and Bundle specification, §3 and §4).
type TrustDomain struct {
	Name      string
	X509Roots *x509.CertPool
	// JWTKeys maps a JWK "kid" to its public key.
	JWTKeys map[string]crypto.PublicKey
}

// Verifier authenticates SVIDs against configured trust domains.
type Verifier struct {
	mu           sync.RWMutex
	trustDomains map[string]*TrustDomain
	audience     string
	now          func() time.Time
}

// NewVerifier returns a Verifier. now is injected for tests.
func NewVerifier(trustDomains []*TrustDomain, audience string, now func() time.Time) *Verifier {
	v := &Verifier{
		trustDomains: make(map[string]*TrustDomain, len(trustDomains)),
		audience:     audience,
		now:          now,
	}
	for _, td := range trustDomains {
		v.trustDomains[td.Name] = td
	}
	return v
}

// SetTrustDomain installs the bundles of one trust domain, replacing any
// it had. SVIDs verified after it returns use the new bundles.
func (v *Verifier) SetTrustDomain(td *TrustDomain) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.trustDomains[td.Name] = td
}

func (v *Verifier) trustDomain(name string) *TrustDomain {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.trustDomains[name]
}

// LoadX509Roots reads a PEM file of CA certificates.
func LoadX509Roots(path string) (*x509.CertPool, error) {
	data, err := readBounded(path)
	if err != nil {
		return nil, err
	}
	return parsePEMRoots(data)
}

func readBounded(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if info.Size() > bundleFileSizeMax {
		return nil, fmt.Errorf("bundle %s larger than %d bytes", path, bundleFileSizeMax)
	}
	data, err := os.ReadFile(path) //nolint:gosec // bundle paths come from the config
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	return data, nil
}

func parsePEMRoots(data []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	count := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("x509 bundle: unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("x509 bundle: %w", err)
		}
		pool.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, errors.New("x509 bundle: no certificates")
	}
	return pool, nil
}
