package server

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dyokto/laissez/internal/testpki"
)

// fakePDP is an AuthZEN Access Evaluation endpoint that answers with
// respond and records what it was asked. It requires laissez's client
// certificate.
type fakePDP struct {
	respond func(w http.ResponseWriter, r *http.Request, req map[string]map[string]string)
	mu      sync.Mutex
	asked   []map[string]map[string]string
	server  *httptest.Server
}

// decide answers every evaluation with a 200 Decision from allow.
func decide(allow func(subject, resource string) bool) *fakePDP {
	return &fakePDP{respond: func(w http.ResponseWriter, r *http.Request,
		req map[string]map[string]string) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
		ok := allow(req["subject"]["id"], req["resource"]["id"])
		_ = json.NewEncoder(w).Encode(map[string]bool{"decision": ok})
	}}
}

// reply answers every evaluation with status and body, echoing the
// request id.
func reply(status int, body string) *fakePDP {
	return &fakePDP{respond: func(w http.ResponseWriter, r *http.Request,
		_ map[string]map[string]string) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}}
}

func (p *fakePDP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req map[string]map[string]string
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	p.asked = append(p.asked, req)
	p.mu.Unlock()
	p.respond(w, r, req)
}

func (p *fakePDP) questions() []map[string]map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]map[string]map[string]string(nil), p.asked...)
}

// start serves p over mutual TLS and returns laissez's [pdp] section.
func (p *fakePDP) start(h *harness) string {
	t := h.t
	srv := httptest.NewUnstartedServer(p)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{h.proxyCA.IssueServer(t, "127.0.0.1")},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    h.trustCA.Pool(),
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p.server = srv
	client := h.trustCA.IssueSVID(t, "spiffe://example.org/laissez", testpki.SVIDOptions{})
	writeFile(t, filepath.Join(h.dir, "pdp-client.pem"), testpki.CertPEM(client))
	writeFile(t, filepath.Join(h.dir, "pdp-client-key.pem"), testpki.KeyPEM(t, client))
	return `
[pdp]
endpoint = "` + srv.URL + `/access/v1/evaluation"
ca_file = "upstream-ca.pem"
client_cert_file = "pdp-client.pem"
client_key_file = "pdp-client-key.pem"
timeout_ms = 2000
`
}

func TestPDPAllowsAndDenies(t *testing.T) {
	pdp := decide(func(subject, resource string) bool {
		return subject == coder && resource != "api.github.com:443"
	})
	h := newHarness(t, harnessOptions{pdp: pdp})
	cases := []struct {
		target string
		want   int
		reason string
	}{
		// Both the PDP and the local policy allow.
		{"pypi.org:443", http.StatusOK, `"reason":"tunnel"`},
		// The local policy would intercept and mint; the PDP says no.
		{"api.github.com:443", http.StatusForbidden, `"reason":"denied by PDP"`},
		// The PDP allows; the local policy does not name the host.
		{"example.com:443", http.StatusForbidden, `"reason":"destination not in policy"`},
	}
	for _, c := range cases {
		if got := h.connect(h.svid(coder), c.target, ""); got != c.want {
			t.Fatalf("CONNECT %s = %d, want %d", c.target, got, c.want)
		}
		if !strings.Contains(h.audit.String(), c.reason) {
			t.Fatalf("CONNECT %s: no %s in audit log:\n%s", c.target, c.reason, h.audit)
		}
	}
	asked := pdp.questions()
	if len(asked) != len(cases) {
		t.Fatalf("PDP asked %d times, want %d", len(asked), len(cases))
	}
	for i, q := range asked {
		if q["subject"]["type"] != "Spiffe" || q["subject"]["id"] != coder ||
			q["action"]["name"] != "CONNECT" ||
			q["resource"]["type"] != "destination" || q["resource"]["id"] != cases[i].target {
			t.Fatalf("question %d = %v", i, q)
		}
	}
	// Every CONNECT record carries the id of the evaluation behind it.
	for _, line := range strings.Split(strings.TrimSpace(h.audit.String()), "\n") {
		if strings.Contains(line, `"method":"CONNECT"`) &&
			!strings.Contains(line, `"pdp_request_id":"`) {
			t.Fatalf("CONNECT record without pdp_request_id: %s", line)
		}
	}
}

func TestPDPIsNotAskedWithoutIdentity(t *testing.T) {
	pdp := decide(func(string, string) bool { return true })
	h := newHarness(t, harnessOptions{pdp: pdp})
	if got := h.connect(nil, "pypi.org:443", ""); got != http.StatusProxyAuthRequired {
		t.Fatalf("CONNECT without identity = %d, want 407", got)
	}
	if n := len(pdp.questions()); n != 0 {
		t.Fatalf("PDP asked %d times about an unauthenticated CONNECT", n)
	}
}

// No decision is no tunnel: each of these must refuse a CONNECT that the
// local policy allows.
func TestPDPFailsClosed(t *testing.T) {
	cases := map[string]*fakePDP{
		"decision not a boolean": reply(http.StatusOK, `{"decision":"true"}`),
		"decision missing":       reply(http.StatusOK, `{"allow":true}`),
		"malformed":              reply(http.StatusOK, `{"decision":tru`),
		"PDP error":              reply(http.StatusInternalServerError, `{"decision":true}`),
	}
	for name, pdp := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, harnessOptions{pdp: pdp})
			got := h.connect(h.svid(coder), "pypi.org:443", "")
			if got != http.StatusServiceUnavailable {
				t.Fatalf("CONNECT = %d, want 503", got)
			}
			if !strings.Contains(h.audit.String(),
				`"decision":"error","reason":"no decision from PDP","status":503`) {
				t.Fatalf("failure not audited:\n%s", h.audit)
			}
		})
	}
}

func TestPDPDown(t *testing.T) {
	pdp := decide(func(string, string) bool { return true })
	h := newHarness(t, harnessOptions{pdp: pdp})
	if got := h.connect(h.svid(coder), "pypi.org:443", ""); got != http.StatusOK {
		t.Fatalf("CONNECT with the PDP up = %d, want 200", got)
	}
	pdp.server.Close()
	got := h.connect(h.svid(coder), "pypi.org:443", "")
	if got != http.StatusServiceUnavailable {
		t.Fatalf("CONNECT with the PDP down = %d, want 503", got)
	}
}
