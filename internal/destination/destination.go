// Package destination parses CONNECT request-targets and policy host names.
package destination

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// hostLengthMax is the longest DNS name accepted (RFC 1035 §2.3.4).
	hostLengthMax = 253
	// labelLengthMax is the longest DNS label accepted (RFC 1035 §2.3.4).
	labelLengthMax = 63
	// authorityLengthMax bounds the CONNECT request-target before parsing.
	authorityLengthMax = hostLengthMax + 1 + 5
)

// ErrInvalidDestination is wrapped by every destination parse error.
var ErrInvalidDestination = errors.New("invalid destination")

// Destination is a DNS host name and a TCP port. Host is lower case.
type Destination struct {
	Host string
	Port uint16
}

// String returns "host:port".
func (d Destination) String() string {
	return d.Host + ":" + strconv.FormatUint(uint64(d.Port), 10)
}

// ParseConnectTarget parses the request-target of a CONNECT request.
//
// RFC 9110 §9.3.6 requires the authority-form of RFC 9112 §3.2.3,
// "uri-host:port", and requires the port. This parser is stricter than
// RFC 3986 §3.2.2: the host must be a DNS name (letters, digits, '-' and
// '.'), because policy is written in DNS names and an IP literal or
// percent-encoded reg-name could otherwise reach a host that policy names
// differently. A trailing dot is rejected for the same reason.
func ParseConnectTarget(target string) (Destination, error) {
	if len(target) > authorityLengthMax {
		return Destination{}, fmt.Errorf("%w: request-target too long", ErrInvalidDestination)
	}
	i := strings.LastIndexByte(target, ':')
	if i < 0 {
		return Destination{}, fmt.Errorf("%w: port is required (RFC 9110 §9.3.6)",
			ErrInvalidDestination)
	}
	port, err := parsePort(target[i+1:])
	if err != nil {
		return Destination{}, err
	}
	host, err := ParseHost(target[:i])
	if err != nil {
		return Destination{}, err
	}
	return Destination{Host: host, Port: port}, nil
}

// ParseHostPort parses "host" or "host:port", defaulting the port to 443.
// It is used for policy entries, not for wire input.
func ParseHostPort(s string) (Destination, error) {
	if strings.IndexByte(s, ':') < 0 {
		host, err := ParseHost(s)
		if err != nil {
			return Destination{}, err
		}
		return Destination{Host: host, Port: 443}, nil
	}
	return ParseConnectTarget(s)
}

// ParseHost validates a DNS host name and returns it in lower case.
func ParseHost(host string) (string, error) {
	if host == "" {
		return "", fmt.Errorf("%w: empty host", ErrInvalidDestination)
	}
	if len(host) > hostLengthMax {
		return "", fmt.Errorf("%w: host too long", ErrInvalidDestination)
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if err := checkLabel(label); err != nil {
			return "", err
		}
	}
	// An all-numeric final label is an IPv4 literal, not a name
	// (RFC 1123 §2.1, RFC 3986 §3.2.2 first-match rule).
	if isAllDigits(labels[len(labels)-1]) {
		return "", fmt.Errorf("%w: IP literal, not a host name", ErrInvalidDestination)
	}
	return strings.ToLower(host), nil
}

func checkLabel(label string) error {
	if label == "" {
		return fmt.Errorf("%w: empty DNS label", ErrInvalidDestination)
	}
	if len(label) > labelLengthMax {
		return fmt.Errorf("%w: DNS label too long", ErrInvalidDestination)
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("%w: DNS label starts or ends with '-'", ErrInvalidDestination)
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !isHostChar(c) {
			return fmt.Errorf("%w: host character %q not allowed", ErrInvalidDestination, c)
		}
	}
	return nil
}

func parsePort(s string) (uint16, error) {
	if s == "" || len(s) > 5 {
		return 0, fmt.Errorf("%w: bad port", ErrInvalidDestination)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("%w: bad port", ErrInvalidDestination)
		}
	}
	if s[0] == '0' {
		return 0, fmt.Errorf("%w: port has a leading zero", ErrInvalidDestination)
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("%w: bad port: %w", ErrInvalidDestination, err)
	}
	return uint16(n), nil
}

func isHostChar(c byte) bool {
	if c >= 'a' && c <= 'z' {
		return true
	}
	if c >= 'A' && c <= 'Z' {
		return true
	}
	if c >= '0' && c <= '9' {
		return true
	}
	return c == '-'
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
