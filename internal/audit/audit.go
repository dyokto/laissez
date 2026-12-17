// Package audit writes one JSON Lines (https://jsonlines.org) record per
// decision laissez makes. Records never contain a credential: a minted token
// appears only as a truncated SHA-256 hash.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

// tokenHashLength is the number of hex characters of the SHA-256 kept. 64
// bits identify a token across logs without making the record a lookup key
// for a full hash.
const tokenHashLength = 16

// Decision values.
const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"
	DecisionError = "error"
)

// Credential kinds. These are labels, not secrets.
//
//nolint:gosec // G101 matches the word "Credential" in the names.
const (
	CredentialNone       = "none"
	CredentialGitHubApp  = "github-installation-token"
	CredentialAWSSession = "aws-sts-session"
)

// Event is one audit record.
type Event struct {
	Time           time.Time `json:"time"`
	Agent          string    `json:"agent,omitempty"`
	IdentityMethod string    `json:"identity_method,omitempty"`
	Destination    string    `json:"destination,omitempty"`
	Method         string    `json:"method,omitempty"`
	Path           string    `json:"path,omitempty"`
	CredentialKind string    `json:"credential_kind"`
	Scope          string    `json:"scope,omitempty"`
	TokenSHA256    string    `json:"token_sha256,omitempty"`
	Decision       string    `json:"decision"`
	Reason         string    `json:"reason,omitempty"`
	Status         int       `json:"status,omitempty"`
	// PDPRequestID is the X-Request-ID of the AuthZEN evaluation behind
	// this decision, if a PDP was asked.
	PDPRequestID string `json:"pdp_request_id,omitempty"`
}

// Logger serializes events to a writer.
type Logger struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

// New returns a Logger writing to w.
func New(w io.Writer, now func() time.Time) *Logger {
	return &Logger{w: w, now: now}
}

// Log writes e as one line. A zero Time is set to now.
func (l *Logger) Log(e Event) error {
	if e.Time.IsZero() {
		e.Time = l.now().UTC()
	}
	if e.Decision == "" {
		return fmt.Errorf("audit: event without decision")
	}
	if e.CredentialKind == "" {
		e.CredentialKind = CredentialNone
	}
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	line = append(line, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.w.Write(line); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

// TokenHash returns the first 16 hex characters of SHA-256(token).
func TokenHash(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:tokenHashLength]
}
