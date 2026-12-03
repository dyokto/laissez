package spiffeid

import (
	"errors"
	"strings"
	"testing"
)

func TestParseValid(t *testing.T) {
	for _, s := range []string{
		"spiffe://example.org",
		"spiffe://example.org/agent/coder",
		"spiffe://a-b_c.d/Path.With-Mixed_Case/1",
	} {
		id, err := Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		if id.String() != s {
			t.Fatalf("round trip: got %q, want %q", id.String(), s)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	for _, s := range []string{
		"",
		"spiffe://",
		"SPIFFE://example.org/a",
		"https://example.org/a",
		"spiffe://Example.org/a",
		"spiffe://example.org:443/a",
		"spiffe://user@example.org/a",
		"spiffe://example.org/",
		"spiffe://example.org//a",
		"spiffe://example.org/a/../b",
		"spiffe://example.org/./b",
		"spiffe://example.org/a?b=c",
		"spiffe://example.org/a#b",
		"spiffe://example.org/a%20b",
		"spiffe://" + strings.Repeat("a", 256),
		"spiffe://example.org/" + strings.Repeat("a", 2048),
	} {
		if _, err := Parse(s); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Parse(%q) = %v, want ErrInvalid", s, err)
		}
	}
}

func TestZero(t *testing.T) {
	var id ID
	if !id.IsZero() {
		t.Fatal("zero ID not reported as zero")
	}
	if id.String() != "" {
		t.Fatal("zero ID has a string form")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("spiffe://example.org/agent/coder")
	f.Add("spiffe://example.org")
	f.Add("spiffe://example.org/a/../b")
	f.Fuzz(func(t *testing.T, s string) {
		id, err := Parse(s)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error does not wrap ErrInvalid: %v", err)
			}
			return
		}
		if id.String() != s {
			t.Fatalf("accepted %q but formats as %q", s, id.String())
		}
		again, err := Parse(id.String())
		if err != nil {
			t.Fatalf("reparse failed: %v", err)
		}
		if again != id {
			t.Fatal("reparse differs")
		}
	})
}
