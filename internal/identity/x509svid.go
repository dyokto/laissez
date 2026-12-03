package identity

import (
	"crypto/x509"
	"fmt"

	"github.com/dyokto/laissez/internal/spiffeid"
)

// chainLengthMax bounds the certificate chain an agent may present.
const chainLengthMax = 8

// VerifyX509SVID authenticates a client certificate chain as an X509-SVID.
//
// It implements the leaf checks of the X509-SVID specification
// (https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md):
// §2 (exactly one URI SAN holding the SPIFFE ID), §4.1 (leaf is not a CA),
// §4.3 (leaf key usage has digitalSignature and neither keyCertSign nor
// cRLSign), and §5.2 (path validation per RFC 5280 §6 against the bundle of
// the trust domain named in the SPIFFE ID, never another trust domain's).
func (v *Verifier) VerifyX509SVID(chain []*x509.Certificate) (Identity, error) {
	if len(chain) == 0 {
		return Identity{}, fmt.Errorf("%w: no client certificate", ErrUnauthenticated)
	}
	if len(chain) > chainLengthMax {
		return Identity{}, fmt.Errorf("%w: chain longer than %d",
			ErrUnauthenticated, chainLengthMax)
	}
	leaf := chain[0]
	id, err := verifyX509SVIDLeaf(leaf)
	if err != nil {
		return Identity{}, err
	}
	td := v.trustDomains[id.TrustDomain()]
	if td == nil || td.X509Roots == nil {
		return Identity{}, fmt.Errorf("%w: no X.509 bundle for trust domain %q",
			ErrUnauthenticated, id.TrustDomain())
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         td.X509Roots,
		Intermediates: intermediates,
		CurrentTime:   v.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return Identity{}, fmt.Errorf("%w: X509-SVID chain: %w", ErrUnauthenticated, err)
	}
	return Identity{ID: id, Method: MethodX509SVID, Expires: leaf.NotAfter}, nil
}

func verifyX509SVIDLeaf(leaf *x509.Certificate) (spiffeid.ID, error) {
	if len(leaf.URIs) != 1 {
		return spiffeid.ID{}, fmt.Errorf("%w: X509-SVID must have exactly one URI SAN (§2)",
			ErrUnauthenticated)
	}
	id, err := spiffeid.Parse(leaf.URIs[0].String())
	if err != nil {
		return spiffeid.ID{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}
	if leaf.IsCA {
		return spiffeid.ID{}, fmt.Errorf("%w: X509-SVID leaf is a CA (§4.1)", ErrUnauthenticated)
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return spiffeid.ID{}, fmt.Errorf("%w: X509-SVID lacks digitalSignature (§4.3)",
			ErrUnauthenticated)
	}
	if leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return spiffeid.ID{}, fmt.Errorf("%w: X509-SVID leaf may sign certificates (§4.3)",
			ErrUnauthenticated)
	}
	return id, nil
}
