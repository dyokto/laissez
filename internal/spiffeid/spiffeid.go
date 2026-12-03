// Package spiffeid parses SPIFFE IDs.
//
// The grammar is the one in the SPIFFE ID specification
// (https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md):
// §2.1 (trust domain), §2.2 (path) and §2.3 (maximum length).
package spiffeid

import (
	"errors"
	"fmt"
	"strings"
)

const (
	scheme = "spiffe://"
	// lengthMax is the maximum length of a SPIFFE ID in bytes (SPIFFE-ID §2.3).
	lengthMax = 2048
	// trustDomainLengthMax is the maximum trust domain length (SPIFFE-ID §2.1).
	trustDomainLengthMax = 255
)

// ID is a parsed SPIFFE ID. The zero value is not a valid ID.
type ID struct {
	trustDomain string
	path        string
}

// ErrInvalid is wrapped by every parse error.
var ErrInvalid = errors.New("invalid SPIFFE ID")

// Parse parses s as a SPIFFE ID. It rejects everything SPIFFE-ID §2 does not
// allow: other schemes, upper case in the trust domain, ports, user info,
// query, fragment, empty, "." or ".." path segments and a trailing slash.
func Parse(s string) (ID, error) {
	if len(s) > lengthMax {
		return ID{}, fmt.Errorf("%w: longer than %d bytes", ErrInvalid, lengthMax)
	}
	if !strings.HasPrefix(s, scheme) {
		return ID{}, fmt.Errorf("%w: scheme must be %q", ErrInvalid, scheme)
	}
	rest := s[len(scheme):]
	trustDomain, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		trustDomain, path = rest[:i], rest[i:]
	}
	if err := ValidateTrustDomain(trustDomain); err != nil {
		return ID{}, err
	}
	if err := validatePath(path); err != nil {
		return ID{}, err
	}
	return ID{trustDomain: trustDomain, path: path}, nil
}

// ValidateTrustDomain checks a trust domain name against SPIFFE-ID §2.1:
// lower case letters, digits, '.', '-' and '_' only.
func ValidateTrustDomain(trustDomain string) error {
	if trustDomain == "" {
		return fmt.Errorf("%w: empty trust domain", ErrInvalid)
	}
	if len(trustDomain) > trustDomainLengthMax {
		return fmt.Errorf("%w: trust domain longer than %d bytes", ErrInvalid, trustDomainLengthMax)
	}
	for i := 0; i < len(trustDomain); i++ {
		c := trustDomain[i]
		if !isTrustDomainChar(c) {
			return fmt.Errorf("%w: trust domain character %q not allowed", ErrInvalid, c)
		}
	}
	return nil
}

// validatePath checks the path component against SPIFFE-ID §2.2.
func validatePath(path string) error {
	if path == "" {
		return nil
	}
	// path starts with '/'; split the segments after it.
	for _, segment := range strings.Split(path[1:], "/") {
		if segment == "" {
			return fmt.Errorf("%w: empty path segment", ErrInvalid)
		}
		if segment == "." || segment == ".." {
			return fmt.Errorf("%w: relative path segment", ErrInvalid)
		}
		for i := 0; i < len(segment); i++ {
			if !isPathChar(segment[i]) {
				return fmt.Errorf("%w: path character %q not allowed", ErrInvalid, segment[i])
			}
		}
	}
	return nil
}

func isTrustDomainChar(c byte) bool {
	if c >= 'a' && c <= 'z' {
		return true
	}
	if c >= '0' && c <= '9' {
		return true
	}
	return c == '.' || c == '-' || c == '_'
}

func isPathChar(c byte) bool {
	if isTrustDomainChar(c) {
		return true
	}
	return c >= 'A' && c <= 'Z'
}

// TrustDomain returns the trust domain name, for example "example.org".
func (id ID) TrustDomain() string { return id.trustDomain }

// Path returns the path, including the leading slash, or "" for none.
func (id ID) Path() string { return id.path }

// IsZero reports whether id is the zero value.
func (id ID) IsZero() bool { return id.trustDomain == "" }

// String returns the URI form of the ID.
func (id ID) String() string {
	if id.IsZero() {
		return ""
	}
	return scheme + id.trustDomain + id.path
}
