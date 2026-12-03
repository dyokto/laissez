package aws

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dyokto/laissez/internal/spiffeid"
)

const (
	// stsAPIVersion is the STS Query API version.
	stsAPIVersion = "2011-06-15"
	// SessionDuration is the shortest AssumeRole session STS allows
	// (AssumeRole, DurationSeconds: minimum 900).
	SessionDuration = 900 * time.Second
	// responseSizeMax bounds an STS response.
	responseSizeMax = 1 << 20
	// sourceIdentityLengthMax is the AssumeRole limit on SourceIdentity
	// and RoleSessionName (2 to 64 characters).
	sourceIdentityLengthMax = 64
)

// ErrAssumeRole is wrapped by every AssumeRole failure.
var ErrAssumeRole = errors.New("aws: AssumeRole")

// STS calls the AssumeRole action of the AWS Security Token Service
// (AWS STS API Reference, "AssumeRole",
// https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html).
type STS struct {
	endpoint string
	region   string
	creds    Credentials
	http     *http.Client
	now      func() time.Time
}

// NewSTS returns a client. creds are the broker's own credentials; they
// sign requests and are never sent to agents.
func NewSTS(endpoint, region string, creds Credentials, httpClient *http.Client,
	now func() time.Time) *STS {
	return &STS{endpoint: endpoint, region: region, creds: creds, http: httpClient, now: now}
}

// AssumeRoleInput is one request.
type AssumeRoleInput struct {
	RoleARN       string
	SessionPolicy string
	Agent         spiffeid.ID
}

// Session is a set of temporary credentials.
type Session struct {
	Credentials Credentials
	Expiration  time.Time
}

// assumeRoleResponse is the XML response of AssumeRole.
type assumeRoleResponse struct {
	Result struct {
		Credentials struct {
			AccessKeyID     string    `xml:"AccessKeyId"`
			SecretAccessKey string    `xml:"SecretAccessKey"`
			SessionToken    string    `xml:"SessionToken"`
			Expiration      time.Time `xml:"Expiration"`
		} `xml:"Credentials"`
	} `xml:"AssumeRoleResult"`
}

// AssumeRole requests a 900-second session for in.RoleARN, narrowed by the
// inline session policy, with SourceIdentity and RoleSessionName derived
// from the agent's SPIFFE ID.
func (s *STS) AssumeRole(ctx context.Context, in AssumeRoleInput) (Session, error) {
	if in.Agent.IsZero() || in.RoleARN == "" || in.SessionPolicy == "" {
		return Session{}, fmt.Errorf("%w: incomplete input", ErrAssumeRole)
	}
	name := SourceIdentity(in.Agent)
	form := url.Values{
		"Action":          {"AssumeRole"},
		"Version":         {stsAPIVersion},
		"RoleArn":         {in.RoleARN},
		"RoleSessionName": {name},
		"SourceIdentity":  {name},
		"DurationSeconds": {strconv.Itoa(int(SessionDuration.Seconds()))},
		"Policy":          {in.SessionPolicy},
	}
	body := []byte(form.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint,
		strings.NewReader(string(body)))
	if err != nil {
		return Session{}, fmt.Errorf("%w: %w", ErrAssumeRole, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	SignV4(req, body, s.creds, s.region, "sts", s.now())
	resp, err := s.http.Do(req)
	if err != nil {
		return Session{}, fmt.Errorf("%w: %w", ErrAssumeRole, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, responseSizeMax))
	if err != nil {
		return Session{}, fmt.Errorf("%w: %w", ErrAssumeRole, err)
	}
	if resp.StatusCode != http.StatusOK {
		return Session{}, fmt.Errorf("%w: status %d", ErrAssumeRole, resp.StatusCode)
	}
	return s.parse(data)
}

func (s *STS) parse(data []byte) (Session, error) {
	var parsed assumeRoleResponse
	if err := xml.Unmarshal(data, &parsed); err != nil {
		return Session{}, fmt.Errorf("%w: response: %w", ErrAssumeRole, err)
	}
	c := parsed.Result.Credentials
	if c.AccessKeyID == "" || c.SecretAccessKey == "" || c.SessionToken == "" {
		return Session{}, fmt.Errorf("%w: response lacks credentials", ErrAssumeRole)
	}
	if !c.Expiration.After(s.now()) {
		return Session{}, fmt.Errorf("%w: session already expired", ErrAssumeRole)
	}
	return Session{
		Credentials: Credentials{
			AccessKeyID:     c.AccessKeyID,
			SecretAccessKey: c.SecretAccessKey,
			SessionToken:    c.SessionToken,
		},
		Expiration: c.Expiration,
	}, nil
}

// SourceIdentity maps a SPIFFE ID onto the AssumeRole character set for
// SourceIdentity and RoleSessionName, [\w+=,.@-]{2,64}.
//
// "spiffe://" is dropped and '/' becomes '@'. SPIFFE IDs never contain '@'
// (SPIFFE-ID §2), and every other SPIFFE ID character is already allowed,
// so the mapping is one to one. A one-character result gets a trailing
// '@' to reach the minimum length; no SPIFFE ID maps to that. An ID that
// maps to more than 64 characters keeps its first 47 and appends '-' and
// 16 hex characters of the SHA-256 of the full ID.
func SourceIdentity(id spiffeid.ID) string {
	mapped := strings.ReplaceAll(id.TrustDomain()+id.Path(), "/", "@")
	if len(mapped) < 2 {
		return mapped + "@"
	}
	if len(mapped) <= sourceIdentityLengthMax {
		return mapped
	}
	sum := sha256.Sum256([]byte(id.String()))
	return mapped[:sourceIdentityLengthMax-17] + "-" + hex.EncodeToString(sum[:])[:16]
}
