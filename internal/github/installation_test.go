package github

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func answering(t *testing.T, status int, body string, got *http.Request) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = *r
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return NewClient("123", testKey(t), srv.URL, srv.Client(), time.Now)
}

func TestInstallation(t *testing.T) {
	var got http.Request
	id, err := answering(t, http.StatusOK, `{"id":42}`, &got).
		Installation(t.Context(), "acme", "app")
	if err != nil || id != 42 {
		t.Fatalf("Installation = %d, %v", id, err)
	}
	if got.Method != http.MethodGet || got.URL.Path != "/repos/acme/app/installation" {
		t.Fatalf("request = %s %s", got.Method, got.URL.Path)
	}
}

func TestInstallationFailures(t *testing.T) {
	for name, reply := range map[string]struct {
		status int
		body   string
	}{
		"not installed": {http.StatusNotFound, `{"id":42}`},
		"bad key":       {http.StatusUnauthorized, `{"id":42}`},
		"no id":         {http.StatusOK, `{}`},
		"not JSON":      {http.StatusOK, `<html>`},
	} {
		t.Run(name, func(t *testing.T) {
			var got http.Request
			id, err := answering(t, reply.status, reply.body, &got).
				Installation(t.Context(), "acme", "app")
			if !errors.Is(err, ErrInstallation) || id != 0 {
				t.Fatalf("Installation = %d, %v", id, err)
			}
		})
	}
}

func TestRevoke(t *testing.T) {
	var got http.Request
	token := Token{Value: "ghs_example"}
	client := answering(t, http.StatusNoContent, "", &got)
	if err := client.Revoke(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	if got.Method != http.MethodDelete || got.URL.Path != "/installation/token" ||
		got.Header.Get("Authorization") != APIAuthorization(token.Value) {
		t.Fatalf("request = %s %s", got.Method, got.URL.Path)
	}
	client = answering(t, http.StatusUnauthorized, "", &got)
	if err := client.Revoke(t.Context(), token); err == nil {
		t.Fatal("a refused revocation was reported as done")
	}
}
