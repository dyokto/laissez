package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

const (
	// jwkCountMax bounds the keys in one bundle.
	jwkCountMax = 64
	// rsaBitsMin is the smallest RSA modulus accepted.
	rsaBitsMin = 2048
	// rsaBitsMax bounds verification cost.
	rsaBitsMax = 8192
)

// jwk is the subset of RFC 7517 §4 and RFC 7518 §6 laissez reads.
type jwk struct {
	KeyType string `json:"kty"`
	KeyID   string `json:"kid"`
	Use     string `json:"use"`
	N       string `json:"n"`
	E       string `json:"e"`
	Curve   string `json:"crv"`
	X       string `json:"x"`
	Y       string `json:"y"`
}

// ParseJWKS parses a JWK Set (RFC 7517 §5) or a SPIFFE bundle (SPIFFE Trust
// Domain and Bundle specification §4), returning the JWT-SVID keys by kid.
//
// SPIFFE bundle §4.2.1 marks keys with "use": "jwt-svid" or "x509-svid".
// Keys marked "x509-svid" are skipped; keys with no "use" are taken as
// JWT-SVID keys so that a plain JWKS file works. Every JWT-SVID key needs a
// "kid" (SPIFFE bundle §4.2.2).
func ParseJWKS(data []byte) (map[string]crypto.PublicKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	if len(set.Keys) > jwkCountMax {
		return nil, fmt.Errorf("jwks: more than %d keys", jwkCountMax)
	}
	keys := make(map[string]crypto.PublicKey, len(set.Keys))
	for _, raw := range set.Keys {
		var k jwk
		if err := json.Unmarshal(raw, &k); err != nil {
			return nil, fmt.Errorf("jwks: %w", err)
		}
		if k.Use == "x509-svid" {
			continue
		}
		if k.Use != "" && k.Use != "jwt-svid" {
			return nil, fmt.Errorf("jwks: key use %q", k.Use)
		}
		if k.KeyID == "" {
			return nil, errors.New("jwks: JWT-SVID key without kid")
		}
		if _, dup := keys[k.KeyID]; dup {
			return nil, fmt.Errorf("jwks: kid %q repeated", k.KeyID)
		}
		pub, err := k.publicKey()
		if err != nil {
			return nil, fmt.Errorf("jwks: kid %q: %w", k.KeyID, err)
		}
		keys[k.KeyID] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks: no JWT-SVID keys")
	}
	return keys, nil
}

func (k jwk) publicKey() (crypto.PublicKey, error) {
	switch k.KeyType {
	case "RSA":
		return k.rsaKey()
	case "EC":
		return k.ecKey()
	default:
		return nil, fmt.Errorf("kty %q not supported", k.KeyType)
	}
}

// rsaKey decodes RFC 7518 §6.3.1 parameters.
func (k jwk) rsaKey() (crypto.PublicKey, error) {
	n, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("n: %w", err)
	}
	e, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, fmt.Errorf("e: %w", err)
	}
	if len(e) == 0 || len(e) > 4 {
		return nil, errors.New("e out of range")
	}
	exponent := new(big.Int).SetBytes(e)
	modulus := new(big.Int).SetBytes(n)
	if modulus.BitLen() < rsaBitsMin || modulus.BitLen() > rsaBitsMax {
		return nil, fmt.Errorf("RSA modulus of %d bits", modulus.BitLen())
	}
	if exponent.Int64() < 3 || exponent.Bit(0) == 0 {
		return nil, errors.New("RSA exponent invalid")
	}
	return &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}, nil
}

// ecKey decodes RFC 7518 §6.2.1 parameters and checks the point is on the
// curve.
func (k jwk) ecKey() (crypto.PublicKey, error) {
	var curve elliptic.Curve
	var size int
	switch k.Curve {
	case "P-256":
		curve, size = elliptic.P256(), 32
	case "P-384":
		curve, size = elliptic.P384(), 48
	case "P-521":
		curve, size = elliptic.P521(), 66
	default:
		return nil, fmt.Errorf("crv %q not supported", k.Curve)
	}
	x, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, fmt.Errorf("x: %w", err)
	}
	y, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, fmt.Errorf("y: %w", err)
	}
	// RFC 7518 §6.2.1.2: x and y are the full coordinate size.
	if len(x) != size || len(y) != size {
		return nil, errors.New("coordinate length")
	}
	point := append([]byte{4}, append(x, y...)...)
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, fmt.Errorf("point: %w", err)
	}
	return pub, nil
}
