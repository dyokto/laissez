// Package pdp asks an OpenID AuthZEN 1.0 Policy Decision Point whether an
// agent may open a tunnel
// (https://openid.net/specs/authorization-api-1_0-final.html).
//
// laissez sends one Access Evaluation request (§6.1) per CONNECT and reads
// the Decision (§5.5, §6.2). Anything but a 200 response holding a JSON
// object with a boolean "decision" is an error, and the caller refuses the
// CONNECT.
package pdp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/dyokto/laissez/internal/destination"
	"github.com/dyokto/laissez/internal/spiffeid"
)

// What laissez asks. A policy at the PDP names the agent as
// Spiffe::"<SPIFFE ID>", the action as Action::"CONNECT" and the
// destination as destination::"<host>:<port>" (in Cedar's notation). The
// subject type is the one omega gives SPIFFE IDs, and the action is the
// HTTP method, as portero and visado send it.
const (
	SubjectType  = "Spiffe"
	ActionName   = "CONNECT"
	ResourceType = "destination"
)

const (
	// responseBytesMax bounds a Decision body.
	responseBytesMax = 64 << 10
	// requestIDBytes is the entropy of an X-Request-ID.
	requestIDBytes = 16
	// idleConnectionsMax bounds pooled connections to the PDP.
	idleConnectionsMax = 16
)

// ErrEvaluation is wrapped by every failure to get a decision.
var ErrEvaluation = errors.New("PDP evaluation failed")

// Client asks one PDP.
type Client struct {
	endpoint string
	timeout  time.Duration
	http     *http.Client
}

// New returns a Client for the Access Evaluation endpoint at endpoint
// (§10.1, default path /access/v1/evaluation). tlsConfig sets the roots and
// the client certificate laissez authenticates with (§11.2); timeout bounds
// one evaluation, including connecting.
func New(endpoint string, tlsConfig *tls.Config, timeout time.Duration) *Client {
	return &Client{
		endpoint: endpoint,
		timeout:  timeout,
		http: &http.Client{
			// Never a proxy from the environment: laissez is the proxy.
			Transport: &http.Transport{
				Proxy:               nil,
				TLSClientConfig:     tlsConfig,
				TLSHandshakeTimeout: timeout,
				MaxIdleConns:        idleConnectionsMax,
				MaxIdleConnsPerHost: idleConnectionsMax,
				IdleConnTimeout:     90 * time.Second,
				ForceAttemptHTTP2:   true,
			},
			// A redirect is not a decision.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// entity is a Subject (§5.1) or Resource (§5.2).
type entity struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// action is an Action (§5.3).
type action struct {
	Name string `json:"name"`
}

// request is an Access Evaluation request (§6.1). It carries no context.
type request struct {
	Subject  entity `json:"subject"`
	Action   action `json:"action"`
	Resource entity `json:"resource"`
}

// Decision is the PDP's answer to one CONNECT.
type Decision struct {
	Allow bool
	// RequestID is the X-Request-ID laissez sent (§10.1.3), for finding
	// the PDP's record of the decision.
	RequestID string
}

// EvaluateConnect asks whether agent may open a tunnel to dest. An error
// wraps ErrEvaluation and means there is no decision. The returned
// RequestID is set even then, when the request was sent.
func (c *Client) EvaluateConnect(ctx context.Context, agent spiffeid.ID,
	dest destination.Destination) (Decision, error) {
	body, err := json.Marshal(request{
		Subject:  entity{Type: SubjectType, ID: agent.String()},
		Action:   action{Name: ActionName},
		Resource: entity{Type: ResourceType, ID: dest.String()},
	})
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %w", ErrEvaluation, err)
	}
	requestID, err := newRequestID()
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %w", ErrEvaluation, err)
	}
	decision := Decision{RequestID: requestID}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint,
		bytes.NewReader(body))
	if err != nil {
		return decision, fmt.Errorf("%w: %w", ErrEvaluation, err)
	}
	// §10.1: a POST with a JSON body.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Request-ID", requestID)
	resp, err := c.http.Do(req)
	if err != nil {
		return decision, fmt.Errorf("%w: %w", ErrEvaluation, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, responseBytesMax+1))
	if err != nil {
		return decision, fmt.Errorf("%w: %w", ErrEvaluation, err)
	}
	if err := checkResponse(resp, requestID, len(data)); err != nil {
		return decision, err
	}
	decision.Allow, err = ParseDecision(data)
	if err != nil {
		return decision, err
	}
	return decision, nil
}

// checkResponse applies §10.1 (a decision is a 200 with a JSON body; a
// deny is not an HTTP error, so any other status is a failure) and §10.1.3
// (the PDP echoes the request identifier).
func checkResponse(resp *http.Response, requestID string, size int) error {
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrEvaluation, resp.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return fmt.Errorf("%w: Content-Type is not application/json", ErrEvaluation)
	}
	if got := resp.Header.Get("X-Request-ID"); got != requestID {
		return fmt.Errorf("%w: X-Request-ID not echoed", ErrEvaluation)
	}
	if size > responseBytesMax {
		return fmt.Errorf("%w: response larger than %d bytes", ErrEvaluation, responseBytesMax)
	}
	return nil
}

// ParseDecision reads a Decision (§5.5): a JSON object (§10.1.1) whose
// "decision" member is a boolean. An optional "context" must be an object;
// laissez does not act on it. Other members are ignored (§10.1.1). A
// member name that appears twice is an error (§11.5, RFC 7493 §2.3), so
// {"decision":true,"decision":false} cannot mean two things.
func ParseDecision(data []byte) (bool, error) {
	members, err := objectMembers(data)
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrEvaluation, err)
	}
	raw, ok := members["decision"]
	if !ok {
		return false, fmt.Errorf("%w: no decision", ErrEvaluation)
	}
	var allow bool
	switch string(raw) {
	case "true":
		allow = true
	case "false":
		allow = false
	default:
		return false, fmt.Errorf("%w: decision is not a boolean", ErrEvaluation)
	}
	if raw, ok := members["context"]; ok {
		if len(raw) == 0 || raw[0] != '{' {
			return false, fmt.Errorf("%w: context is not an object", ErrEvaluation)
		}
	}
	return allow, nil
}

// objectMembers splits one JSON object into its members, refusing a
// repeated name and anything after the object.
func objectMembers(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("response is not a JSON object")
	}
	members := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, ok := token.(string)
		if !ok {
			return nil, errors.New("member name is not a string")
		}
		if _, dup := members[name]; dup {
			return nil, fmt.Errorf("member %q repeated", name)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		members[name] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON object")
	}
	return members, nil
}

func newRequestID() (string, error) {
	raw := make([]byte, requestIDBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("request id: %w", err)
	}
	return hex.EncodeToString(raw), nil
}
