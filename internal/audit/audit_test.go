package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestLog(t *testing.T) {
	var buf bytes.Buffer
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	l := New(&buf, func() time.Time { return now })
	token := "ghs_secret"
	err := l.Log(Event{Agent: "spiffe://a/b", Decision: DecisionAllow,
		TokenSHA256: TokenHash(token)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), token) {
		t.Fatal("token in audit record")
	}
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["credential_kind"] != CredentialNone {
		t.Fatalf("credential_kind = %v", got["credential_kind"])
	}
	if len(got["token_sha256"].(string)) != tokenHashLength {
		t.Fatalf("token hash length")
	}
	if err := l.Log(Event{}); err == nil {
		t.Fatal("event without decision accepted")
	}
	if TokenHash("") != "" {
		t.Fatal("hash of empty token")
	}
}
