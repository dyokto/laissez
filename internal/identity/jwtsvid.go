package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"math/big"
	"strings"
	"time"

	"github.com/dyokto/laissez/internal/spiffeid"
)

// jwtLengthMax bounds a JWT-SVID before any decoding.
const jwtLengthMax = 8 << 10

// jwtHeader is the JOSE header (RFC 7515 §4.1) as JWT-SVID §2 constrains it.
type jwtHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
	Critical  any    `json:"crit"`
}

// jwtClaims are the registered claims of RFC 7519 §4.1 that JWT-SVID §3
// requires or laissez checks.
type jwtClaims struct {
	Subject   string          `json:"sub"`
	Audience  json.RawMessage `json:"aud"`
	Expiry    *json.Number    `json:"exp"`
	NotBefore *json.Number    `json:"nbf"`
}

type jwtAlgorithm struct {
	newHash func() hash.Hash
	hash    crypto.Hash
	family  string // "RS", "PS" or "ES"
	size    int    // ECDSA coordinate size in bytes
}

// lookupAlgorithm returns the "alg" values JWT-SVID §2.1 allows (RFC 7518
// §3.1). "none" and HMAC are absent on purpose.
func lookupAlgorithm(name string) (jwtAlgorithm, bool) {
	switch name {
	case "RS256":
		return jwtAlgorithm{sha256.New, crypto.SHA256, "RS", 0}, true
	case "RS384":
		return jwtAlgorithm{sha512.New384, crypto.SHA384, "RS", 0}, true
	case "RS512":
		return jwtAlgorithm{sha512.New, crypto.SHA512, "RS", 0}, true
	case "PS256":
		return jwtAlgorithm{sha256.New, crypto.SHA256, "PS", 0}, true
	case "PS384":
		return jwtAlgorithm{sha512.New384, crypto.SHA384, "PS", 0}, true
	case "PS512":
		return jwtAlgorithm{sha512.New, crypto.SHA512, "PS", 0}, true
	case "ES256":
		return jwtAlgorithm{sha256.New, crypto.SHA256, "ES", 32}, true
	case "ES384":
		return jwtAlgorithm{sha512.New384, crypto.SHA384, "ES", 48}, true
	case "ES512":
		return jwtAlgorithm{sha512.New, crypto.SHA512, "ES", 66}, true
	default:
		return jwtAlgorithm{}, false
	}
}

// VerifyJWTSVID authenticates a compact-serialized JWT-SVID
// (https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md).
//
// It checks, in order: the header (§2: alg from the allowed list, typ "JWT"
// or "JOSE" if present, no crit), the signature with the key named by kid
// from the bundle of the trust domain in sub (§4), then the claims of §3:
// sub is a SPIFFE ID, aud contains the configured audience, exp is in the
// future (RFC 7519 §4.1.4), and nbf, if present, is not (RFC 7519 §4.1.5).
func (v *Verifier) VerifyJWTSVID(token string) (Identity, error) {
	if len(token) > jwtLengthMax {
		return Identity{}, fmt.Errorf("%w: JWT-SVID too long", ErrUnauthenticated)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, fmt.Errorf("%w: JWT-SVID is not a JWS compact serialization",
			ErrUnauthenticated)
	}
	var header jwtHeader
	if err := decodeSegment(parts[0], &header); err != nil {
		return Identity{}, err
	}
	algorithm, err := checkHeader(header)
	if err != nil {
		return Identity{}, err
	}
	var claims jwtClaims
	if err := decodeSegment(parts[1], &claims); err != nil {
		return Identity{}, err
	}
	id, err := spiffeid.Parse(claims.Subject)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: sub: %w", ErrUnauthenticated, err)
	}
	td := v.trustDomains[id.TrustDomain()]
	if td == nil || td.JWTKeys == nil {
		return Identity{}, fmt.Errorf("%w: no JWT bundle for trust domain %q",
			ErrUnauthenticated, id.TrustDomain())
	}
	key, ok := td.JWTKeys[header.KeyID]
	if !ok {
		return Identity{}, fmt.Errorf("%w: unknown kid", ErrUnauthenticated)
	}
	signed := token[:len(parts[0])+1+len(parts[1])]
	if err := verifySignature(algorithm, key, signed, parts[2]); err != nil {
		return Identity{}, err
	}
	expires, err := v.checkClaims(claims)
	if err != nil {
		return Identity{}, err
	}
	return Identity{ID: id, Method: MethodJWTSVID, Expires: expires}, nil
}

func decodeSegment(segment string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return fmt.Errorf("%w: JWT segment: %w", ErrUnauthenticated, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(into); err != nil {
		return fmt.Errorf("%w: JWT segment: %w", ErrUnauthenticated, err)
	}
	return nil
}

func checkHeader(header jwtHeader) (jwtAlgorithm, error) {
	algorithm, ok := lookupAlgorithm(header.Algorithm)
	if !ok {
		return jwtAlgorithm{}, fmt.Errorf("%w: alg %q not allowed (JWT-SVID §2.1)",
			ErrUnauthenticated, header.Algorithm)
	}
	if header.Type != "" && header.Type != "JWT" && header.Type != "JOSE" {
		return jwtAlgorithm{}, fmt.Errorf("%w: typ %q (JWT-SVID §2.3)",
			ErrUnauthenticated, header.Type)
	}
	// RFC 7515 §4.1.11: a recipient that does not understand a critical
	// extension must reject the JWS. laissez understands none.
	if header.Critical != nil {
		return jwtAlgorithm{}, fmt.Errorf("%w: crit not supported", ErrUnauthenticated)
	}
	// Deviation: JWT-SVID §2.2 makes kid optional. laissez requires it so
	// that exactly one key is tried.
	if header.KeyID == "" {
		return jwtAlgorithm{}, fmt.Errorf("%w: kid is required", ErrUnauthenticated)
	}
	return algorithm, nil
}

func verifySignature(algorithm jwtAlgorithm, key crypto.PublicKey, signed, encoded string) error {
	signature, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("%w: signature encoding: %w", ErrUnauthenticated, err)
	}
	h := algorithm.newHash()
	h.Write([]byte(signed))
	digest := h.Sum(nil)
	switch algorithm.family {
	case "RS", "PS":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: alg does not match key type", ErrUnauthenticated)
		}
		if algorithm.family == "RS" {
			err = rsa.VerifyPKCS1v15(pub, algorithm.hash, digest, signature)
		} else {
			options := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
			err = rsa.VerifyPSS(pub, algorithm.hash, digest, signature, options)
		}
	case "ES":
		err = verifyECDSA(algorithm, key, digest, signature)
	}
	if err != nil {
		return fmt.Errorf("%w: signature: %w", ErrUnauthenticated, err)
	}
	return nil
}

// verifyECDSA checks an RFC 7518 §3.4 signature: R and S, each the full
// coordinate size, concatenated.
func verifyECDSA(algorithm jwtAlgorithm, key crypto.PublicKey, digest, signature []byte) error {
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("alg does not match key type")
	}
	if (pub.Curve.Params().BitSize+7)/8 != algorithm.size {
		return fmt.Errorf("alg does not match curve")
	}
	if len(signature) != 2*algorithm.size {
		return fmt.Errorf("signature length")
	}
	r := new(big.Int).SetBytes(signature[:algorithm.size])
	s := new(big.Int).SetBytes(signature[algorithm.size:])
	if !ecdsa.Verify(pub, digest, r, s) {
		return fmt.Errorf("verification failed")
	}
	return nil
}

func (v *Verifier) checkClaims(claims jwtClaims) (time.Time, error) {
	if !audienceContains(claims.Audience, v.audience) {
		return time.Time{}, fmt.Errorf("%w: aud does not contain %q (JWT-SVID §3.2)",
			ErrUnauthenticated, v.audience)
	}
	if claims.Expiry == nil {
		return time.Time{}, fmt.Errorf("%w: exp is required (JWT-SVID §3.3)", ErrUnauthenticated)
	}
	expires, err := numericDate(*claims.Expiry)
	if err != nil {
		return time.Time{}, err
	}
	now := v.now()
	if !now.Before(expires) {
		return time.Time{}, fmt.Errorf("%w: JWT-SVID expired", ErrUnauthenticated)
	}
	if claims.NotBefore != nil {
		notBefore, err := numericDate(*claims.NotBefore)
		if err != nil {
			return time.Time{}, err
		}
		if now.Before(notBefore) {
			return time.Time{}, fmt.Errorf("%w: JWT-SVID not yet valid", ErrUnauthenticated)
		}
	}
	return expires, nil
}

// numericDate parses an RFC 7519 §2 NumericDate. Fractions are truncated.
func numericDate(n json.Number) (time.Time, error) {
	f, err := n.Float64()
	if err != nil || f < 0 || f > 1<<40 {
		return time.Time{}, fmt.Errorf("%w: bad NumericDate", ErrUnauthenticated)
	}
	return time.Unix(int64(f), 0), nil
}

// audienceContains reads aud as a string or an array of strings
// (RFC 7519 §4.1.3).
func audienceContains(raw json.RawMessage, audience string) bool {
	if audience == "" {
		return false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == audience
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return false
	}
	for _, a := range many {
		if a == audience {
			return true
		}
	}
	return false
}
