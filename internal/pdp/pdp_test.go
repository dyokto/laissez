package pdp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/destination"
	"github.com/dyokto/laissez/internal/spiffeid"
)

const agent = "spiffe://example.org/agent/coder"

// fakePDP answers every evaluation with respond, after checking the request
// is the one AuthZEN 1.0 §6.1 and §10.1 describe.
func fakePDP(t *testing.T, respond http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/access/v1/evaluation" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type %q", r.Header.Get("Content-Type"))
		}
		if len(r.Header.Get("X-Request-ID")) != 32 {
			t.Errorf("X-Request-ID %q", r.Header.Get("X-Request-ID"))
		}
		body, _ := io.ReadAll(r.Body)
		want := `{"subject":{"type":"Spiffe","id":"` + agent + `"},` +
			`"action":{"name":"CONNECT"},` +
			`"resource":{"type":"destination","id":"api.github.com:443"}}`
		if string(body) != want {
			t.Errorf("body %s\nwant %s", body, want)
		}
		respond(w, r)
	}))
	t.Cleanup(srv.Close)
	tlsConfig := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	return New(srv.URL+"/access/v1/evaluation", tlsConfig, 500*time.Millisecond)
}

// answer writes a 200 JSON response with body, echoing X-Request-ID.
func answer(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
		_, _ = io.WriteString(w, body)
	}
}

func evaluate(t *testing.T, c *Client) (Decision, error) {
	t.Helper()
	id, err := spiffeid.Parse(agent)
	if err != nil {
		t.Fatal(err)
	}
	dest, err := destination.ParseConnectTarget("api.github.com:443")
	if err != nil {
		t.Fatal(err)
	}
	return c.EvaluateConnect(context.Background(), id, dest)
}

func TestEvaluateConnect(t *testing.T) {
	for body, want := range map[string]bool{
		`{"decision":true}`:  true,
		`{"decision":false}`: false,
		// Unknown members are ignored (§10.1.1), and so is context (§5.5.1).
		`{"decision":true,"context":{"reasons":["p1"]},"reasons":["p1"]}`: true,
		`{"context":{"reason_admin":{"en":"no"}},"decision":false}`:       false,
		" {\n \"decision\" : true\n}\n":                                   true,
	} {
		decision, err := evaluate(t, fakePDP(t, answer(body)))
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if decision.Allow != want {
			t.Fatalf("%s: allow = %v, want %v", body, decision.Allow, want)
		}
		if decision.RequestID == "" {
			t.Fatalf("%s: no request id", body)
		}
	}
}

// Every case here must leave the CONNECT without an allow.
func TestEvaluateConnectFailsClosed(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"decision is a string": answer(`{"decision":"true"}`),
		"decision is a number": answer(`{"decision":1}`),
		"decision is null":     answer(`{"decision":null}`),
		"decision is missing":  answer(`{"context":{}}`),
		"decision repeated":    answer(`{"decision":true,"decision":false}`),
		"context not object":   answer(`{"decision":true,"context":"ok"}`),
		"not an object":        answer(`[{"decision":true}]`),
		"not JSON":             answer(`decision=true`),
		"truncated":            answer(`{"decision":true`),
		"trailing data":        answer(`{"decision":true}{"decision":false}`),
		"empty body":           answer(``),
		"too large": answer(`{"decision":true,"context":{"pad":"` +
			strings.Repeat("a", responseBytesMax) + `"}}`),
		"status 500": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
			http.Error(w, `{"decision":true}`, http.StatusInternalServerError)
		},
		"status 401": func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "who are you", http.StatusUnauthorized)
		},
		"status 403 with a decision": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"decision":true}`)
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		},
		"not application/json": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
			_, _ = io.WriteString(w, `{"decision":true}`)
		},
		"request id not echoed": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"decision":true}`)
		},
		"other request id": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-ID", "someone-else")
			_, _ = io.WriteString(w, `{"decision":true}`)
		},
		"slower than the timeout": func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
			answer(`{"decision":true}`)(w, r)
		},
	}
	for name, respond := range cases {
		t.Run(name, func(t *testing.T) {
			decision, err := evaluate(t, fakePDP(t, respond))
			if !errors.Is(err, ErrEvaluation) {
				t.Fatalf("err = %v, want ErrEvaluation", err)
			}
			if decision.Allow {
				t.Fatal("allow returned with an error")
			}
		})
	}
}

func TestEvaluateConnectPDPDown(t *testing.T) {
	srv := httptest.NewTLSServer(answer(`{"decision":true}`))
	tlsConfig := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	c := New(srv.URL+"/access/v1/evaluation", tlsConfig, 500*time.Millisecond)
	srv.Close()
	decision, err := evaluate(t, c)
	if !errors.Is(err, ErrEvaluation) || decision.Allow {
		t.Fatalf("PDP down: %+v, %v", decision, err)
	}
}

func TestEvaluateConnectUntrustedPDP(t *testing.T) {
	srv := httptest.NewTLSServer(answer(`{"decision":true}`))
	t.Cleanup(srv.Close)
	// No roots for httptest's certificate: the system roots do not have it.
	c := New(srv.URL+"/access/v1/evaluation", &tls.Config{MinVersion: tls.VersionTLS12},
		500*time.Millisecond)
	if decision, err := evaluate(t, c); !errors.Is(err, ErrEvaluation) || decision.Allow {
		t.Fatalf("untrusted PDP: %+v, %v", decision, err)
	}
}

func FuzzParseDecision(f *testing.F) {
	f.Add([]byte(`{"decision":true}`))
	f.Add([]byte(`{"decision":false,"context":{"reasons":["a"]}}`))
	f.Add([]byte(`{"decision":true,"decision":false}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		allow, err := ParseDecision(data)
		if err != nil {
			if !errors.Is(err, ErrEvaluation) {
				t.Fatalf("error does not wrap ErrEvaluation: %v", err)
			}
			if allow {
				t.Fatal("allow returned with an error")
			}
			return
		}
		// Whatever was accepted is one object whose decision is the boolean
		// returned.
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("accepted %q, which is not a JSON object: %v", data, err)
		}
		if doc["decision"] != allow {
			t.Fatalf("accepted %q as %v", data, allow)
		}
	})
}
