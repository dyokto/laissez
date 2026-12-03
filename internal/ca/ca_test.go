package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestLeafVerifies(t *testing.T) {
	a, err := New([]string{"api.github.com", "github.com"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := a.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	_, err = leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.github.com", Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	again, err := a.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if again != leaf {
		t.Fatal("leaf not cached")
	}
}

func TestLeafRefusesOtherHosts(t *testing.T) {
	a, err := New([]string{"api.github.com"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"evil.example", "github.com", "127.0.0.1", ""} {
		if _, err := a.Leaf(h); !errors.Is(err, ErrNotPermitted) {
			t.Fatalf("Leaf(%q) = %v, want ErrNotPermitted", h, err)
		}
	}
}

// TestNameConstraintsHold signs certificates with the CA key directly, as an
// attacker holding the key would, and checks that a verifier rejects every
// name outside the constraints.
func TestNameConstraintsHold(t *testing.T) {
	a, err := New([]string{"api.github.com"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	if !a.Certificate().PermittedDNSDomainsCritical {
		t.Fatal("name constraints not critical")
	}
	forge := func(dns []string, ips []net.IP) *x509.Certificate {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "x"},
			DNSNames: dns, IPAddresses: ips,
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	cases := []struct {
		dns  []string
		ips  []net.IP
		name string
	}{
		{[]string{"evil.example"}, nil, "evil.example"},
		{[]string{"github.com"}, nil, "github.com"},
		{nil, []net.IP{net.ParseIP("10.0.0.1")}, "10.0.0.1"},
	}
	for _, c := range cases {
		cert := forge(c.dns, c.ips)
		_, err := cert.Verify(x509.VerifyOptions{DNSName: c.name, Roots: roots})
		if err == nil {
			t.Fatalf("certificate for %s verified under the constrained CA", c.name)
		}
	}
}

func TestNewRequiresHosts(t *testing.T) {
	if _, err := New(nil, time.Now); err == nil {
		t.Fatal("CA without constraints created")
	}
}
