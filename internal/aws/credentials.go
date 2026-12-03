package aws

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/dyokto/laissez/internal/audit"
	"github.com/dyokto/laissez/internal/identity"
	"github.com/dyokto/laissez/internal/policy"
	"github.com/dyokto/laissez/internal/tokencache"
)

const (
	// CredentialsPath is the path the endpoint serves. Agents set
	// AWS_CONTAINER_CREDENTIALS_FULL_URI to http://<credentials_listen> plus
	// this path.
	CredentialsPath = "/v1/credentials"
	// renewBefore drops a cached session five minutes before it expires, so
	// an agent never receives credentials with less than that left.
	renewBefore = 5 * time.Minute
	// authorizationLengthMax bounds the Authorization header read.
	authorizationLengthMax = 8 << 10
)

// AssumeRoler is satisfied by *STS.
type AssumeRoler interface {
	AssumeRole(ctx context.Context, in AssumeRoleInput) (Session, error)
}

// CredentialServer serves the container credential provider endpoint
// (AWS SDKs and Tools Reference Guide, "Container credential provider",
// https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html).
//
// The SDK reads AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE and sends its
// contents as the Authorization header on every request. laissez treats
// that value as the agent's credential: a JWT-SVID, or a per-agent random
// token laissez wrote at start.
type CredentialServer struct {
	sts          AssumeRoler
	stsHost      string
	authenticate func(authorization string) (identity.Identity, error)
	policy       *policy.Policy
	cache        *tokencache.Cache[Session]
	audit        *audit.Logger
	log          *slog.Logger
	now          func() time.Time
}

// NewCredentialServer wires the endpoint. authenticate maps the raw
// Authorization header to an identity or fails.
func NewCredentialServer(sts AssumeRoler, stsEndpoint string, p *policy.Policy,
	auditLog *audit.Logger, log *slog.Logger, now func() time.Time,
	authenticate func(authorization string) (identity.Identity, error)) *CredentialServer {
	host := stsEndpoint
	if u, err := url.Parse(stsEndpoint); err == nil {
		host = u.Host
	}
	return &CredentialServer{
		sts: sts, stsHost: host, authenticate: authenticate, policy: p,
		cache: tokencache.New[Session](1024, renewBefore, now),
		audit: auditLog, log: log, now: now,
	}
}

// containerCredentials is the JSON body the SDK container provider reads.
type containerCredentials struct {
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	Token           string `json:"Token"`
	Expiration      string `json:"Expiration"`
}

func (c *CredentialServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	event := audit.Event{
		Destination:    c.stsHost,
		Method:         r.Method,
		Path:           r.URL.Path,
		CredentialKind: audit.CredentialAWSSession,
	}
	status, reason, session := c.serve(r, &event)
	event.Status = status
	if status != http.StatusOK {
		event.Decision = audit.DecisionDeny
		if status >= 500 {
			event.Decision = audit.DecisionError
		}
		event.Reason = reason
		_ = c.record(event)
		writeError(w, status, reason)
		return
	}
	event.Decision = audit.DecisionAllow
	event.TokenSHA256 = audit.TokenHash(session.Credentials.SessionToken)
	// No audit record, no credentials.
	if err := c.record(event); err != nil {
		writeError(w, http.StatusInternalServerError, "audit unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(containerCredentials{
		AccessKeyID:     session.Credentials.AccessKeyID,
		SecretAccessKey: session.Credentials.SecretAccessKey,
		Token:           session.Credentials.SessionToken,
		Expiration:      session.Expiration.UTC().Format(time.RFC3339),
	})
}

func (c *CredentialServer) serve(r *http.Request, event *audit.Event) (int, string, Session) {
	if r.URL.Path != CredentialsPath {
		return http.StatusNotFound, "unknown path", Session{}
	}
	if r.Method != http.MethodGet {
		return http.StatusMethodNotAllowed, "method not allowed", Session{}
	}
	header := r.Header.Get("Authorization")
	if header == "" || len(header) > authorizationLengthMax {
		return http.StatusUnauthorized, "no agent credential", Session{}
	}
	id, err := c.authenticate(header)
	if err != nil {
		return http.StatusUnauthorized, "agent credential rejected", Session{}
	}
	event.Agent = id.ID.String()
	event.IdentityMethod = string(id.Method)
	agent := c.policy.Agent(id.ID)
	if agent == nil || agent.AWS == nil {
		return http.StatusForbidden, "no AWS policy for agent", Session{}
	}
	event.Scope = agent.AWS.RoleARN
	in := AssumeRoleInput{RoleARN: agent.AWS.RoleARN, SessionPolicy: agent.AWS.SessionPolicy,
		Agent: id.ID}
	session, err := c.cache.Get(r.Context(), id.ID.String(),
		func(ctx context.Context) (Session, time.Time, error) {
			s, err := c.sts.AssumeRole(ctx, in)
			return s, s.Expiration, err
		})
	if err != nil {
		c.log.Warn("assume role failed", "agent", id.ID.String(), "error", err)
		if errors.Is(err, context.Canceled) {
			return http.StatusServiceUnavailable, "request canceled", Session{}
		}
		return http.StatusBadGateway, "STS AssumeRole failed", Session{}
	}
	return http.StatusOK, "", session
}

func (c *CredentialServer) record(e audit.Event) error {
	err := c.audit.Log(e)
	if err != nil {
		c.log.Error("audit write failed", "error", err)
	}
	return err
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"code":    http.StatusText(status),
		"message": message,
	})
}
