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
	"strconv"
	"time"
)

const (
	// jwkCountMax bounds the keys in one bundle.
	jwkCountMax = 64
	// rsaBitsMin is the smallest RSA modulus accepted.
	rsaBitsMin = 2048
	// rsaBitsMax bounds verification cost.
	rsaBitsMax = 8192
	// refreshHintMax bounds spiffe_refresh_hint, in seconds.
	refreshHintMax = 1 << 32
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

// JWTBundle is the JWT-SVID part of a JWK Set or SPIFFE bundle.
type JWTBundle struct {
	// Keys maps a JWK "kid" to its public key. It may be empty: SPIFFE
	// bundle §4.1.3 says an empty bundle revokes the trust domain's keys.
	Keys map[string]crypto.PublicKey
	// Sequence is spiffe_sequence (SPIFFE bundle §4.1.1), if HasSequence.
	Sequence    uint64
	HasSequence bool
	// RefreshHint is spiffe_refresh_hint (SPIFFE bundle §4.1.2). Zero when
	// the bundle has none or sets it to 0.
	RefreshHint time.Duration
}

// ParseJWKS parses a JWK Set or SPIFFE bundle with ParseJWTBundle and
// returns its JWT-SVID keys. A bundle without one is an error: at startup
// it is a configuration mistake, not a revocation.
func ParseJWKS(data []byte) (map[string]crypto.PublicKey, error) {
	bundle, err := ParseJWTBundle(data)
	if err != nil {
		return nil, err
	}
	if len(bundle.Keys) == 0 {
		return nil, errors.New("jwks: no JWT-SVID keys")
	}
	return bundle.Keys, nil
}

// ParseJWTBundle parses a JWK Set (RFC 7517 §5) or a SPIFFE bundle (SPIFFE
// Trust Domain and Bundle specification §4) and returns its JWT-SVID keys
// by kid, with spiffe_sequence and spiffe_refresh_hint when present.
//
// The "keys" member is required (§4.1.3). A key whose "use" is set to
// anything but "jwt-svid", or whose "kty" laissez does not support, is
// skipped (§4.2.1, §4.2.2). A key with no "use" is taken as a JWT-SVID key
// so that a plain JWKS file works. Every JWT-SVID key needs a "kid"
// (JWT-SVID §6.1); a malformed key fails the whole bundle.
func ParseJWTBundle(data []byte) (*JWTBundle, error) {
	var set struct {
		Keys        *[]json.RawMessage `json:"keys"`
		Sequence    json.RawMessage    `json:"spiffe_sequence"`
		RefreshHint json.RawMessage    `json:"spiffe_refresh_hint"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	if set.Keys == nil {
		return nil, errors.New("jwks: no keys member")
	}
	if len(*set.Keys) > jwkCountMax {
		return nil, fmt.Errorf("jwks: more than %d keys", jwkCountMax)
	}
	bundle := &JWTBundle{Keys: make(map[string]crypto.PublicKey, len(*set.Keys))}
	// Both are JSON integers when set (§4.1.1, §4.1.2). The raw text is
	// parsed so that a string, a fraction or an exponent is refused.
	if set.Sequence != nil {
		seq, err := strconv.ParseUint(string(set.Sequence), 10, 64)
		if err != nil {
			return nil, errors.New("jwks: spiffe_sequence is not a non-negative integer")
		}
		bundle.Sequence, bundle.HasSequence = seq, true
	}
	if set.RefreshHint != nil {
		hint, err := strconv.ParseUint(string(set.RefreshHint), 10, 64)
		if err != nil {
			return nil, errors.New("jwks: spiffe_refresh_hint is not a non-negative integer")
		}
		// Clamped so the Duration cannot overflow; any hint this long is
		// "rarely" to a consumer.
		bundle.RefreshHint = time.Duration(min(hint, refreshHintMax)) * time.Second
	}
	for _, raw := range *set.Keys {
		var k jwk
		if err := json.Unmarshal(raw, &k); err != nil {
			return nil, fmt.Errorf("jwks: %w", err)
		}
		if k.Use != "" && k.Use != "jwt-svid" {
			continue
		}
		if k.KeyType != "RSA" && k.KeyType != "EC" {
			continue
		}
		if k.KeyID == "" {
			return nil, errors.New("jwks: JWT-SVID key without kid")
		}
		if _, dup := bundle.Keys[k.KeyID]; dup {
			return nil, fmt.Errorf("jwks: kid %q repeated", k.KeyID)
		}
		pub, err := k.publicKey()
		if err != nil {
			return nil, fmt.Errorf("jwks: kid %q: %w", k.KeyID, err)
		}
		bundle.Keys[k.KeyID] = pub
	}
	return bundle, nil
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
