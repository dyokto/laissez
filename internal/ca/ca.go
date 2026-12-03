// Package ca is the in-memory certificate authority laissez uses to
// terminate agent TLS for hosts where it injects credentials.
//
// The CA key is generated at start, lives only in process memory, and is
// gone when the process exits. The CA certificate carries a critical name
// constraints extension (RFC 5280 §4.2.1.10) that permits only the
// intercepted host names and excludes every IP address, so a client that
// trusts it cannot be made to accept a certificate for any other name, even
// if the key leaked.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	// caValidity is the lifetime of the CA certificate. A restart makes a
	// new CA, so this only has to outlive one process.
	caValidity = 30 * 24 * time.Hour
	// leafValidity is the lifetime of an issued server certificate.
	leafValidity = 24 * time.Hour
	// leafRenewBefore re-issues a cached leaf this long before it expires.
	leafRenewBefore = time.Hour
	// clockSkew backdates NotBefore so a client with a slightly slow clock
	// still accepts a fresh certificate.
	clockSkew = 5 * time.Minute
)

// ErrNotPermitted is returned when asked to issue for a name outside the
// constraints.
var ErrNotPermitted = errors.New("host not permitted by the CA name constraints")

// Authority issues server certificates for a fixed set of host names.
type Authority struct {
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey
	hosts   map[string]bool
	now     func() time.Time

	mu     sync.Mutex
	leaves map[string]*tls.Certificate // bounded by len(hosts)
}

// New creates a CA constrained to hosts. hosts must be non-empty, lower
// case DNS names.
func New(hosts []string, now func() time.Time) (*Authority, error) {
	if len(hosts) == 0 {
		return nil, errors.New("ca: no hosts to constrain to")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ca: key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	start := now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "laissez interception CA"},
		NotBefore:             start.Add(-clockSkew),
		NotAfter:              start.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		// RFC 5280 §4.2.1.10: a dNSName constraint matches the name and
		// every name with labels added on the left.
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         slices.Clone(hosts),
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("ca: certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("ca: certificate: %w", err)
	}
	a := &Authority{
		cert:    cert,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:     key,
		hosts:   make(map[string]bool, len(hosts)),
		now:     now,
		leaves:  make(map[string]*tls.Certificate, len(hosts)),
	}
	for _, h := range hosts {
		a.hosts[h] = true
	}
	return a, nil
}

// CertPEM returns the CA certificate. It never returns key material.
func (a *Authority) CertPEM() []byte { return slices.Clone(a.certPEM) }

// Certificate returns the parsed CA certificate.
func (a *Authority) Certificate() *x509.Certificate { return a.cert }

// Leaf returns a server certificate for host, issuing one if the cached one
// is missing or close to expiry.
func (a *Authority) Leaf(host string) (*tls.Certificate, error) {
	if !a.hosts[host] {
		return nil, fmt.Errorf("%w: %q", ErrNotPermitted, host)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if leaf, ok := a.leaves[host]; ok && now.Before(leaf.Leaf.NotAfter.Add(-leafRenewBefore)) {
		return leaf, nil
	}
	leaf, err := a.issue(host, now)
	if err != nil {
		return nil, err
	}
	a.leaves[host] = leaf
	return leaf, nil
}

func (a *Authority) issue(host string, now time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ca: leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(leafValidity)
	if notAfter.After(a.cert.NotAfter) {
		notAfter = a.cert.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, fmt.Errorf("ca: leaf: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("ca: leaf: %w", err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("ca: serial: %w", err)
	}
	return serial.Add(serial, big.NewInt(1)), nil
}
