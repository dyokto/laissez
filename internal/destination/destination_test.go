package destination

import (
	"errors"
	"testing"
)

func TestParseConnectTarget(t *testing.T) {
	d, err := ParseConnectTarget("API.GitHub.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if d.Host != "api.github.com" || d.Port != 443 {
		t.Fatalf("got %+v", d)
	}
	if d.String() != "api.github.com:443" {
		t.Fatalf("String = %q", d.String())
	}
}

func TestParseConnectTargetRejects(t *testing.T) {
	for _, s := range []string{
		"", "api.github.com", "api.github.com:", ":443", "api.github.com:0443",
		"api.github.com:65536", "api.github.com:+443", "api.github.com:-1",
		"user@api.github.com:443", "[::1]:443", "127.0.0.1:443x",
		"api.github.com.:443", "api..github.com:443", "-a.com:443", "a-.com:443",
		"a_b.com:443", "http://api.github.com:443", "api.github.com:443/",
		"api.github.com%2e:443", "api.github.com:443:443", "127.0.0.1:443", "1:443",
	} {
		if _, err := ParseConnectTarget(s); !errors.Is(err, ErrInvalidDestination) {
			t.Fatalf("ParseConnectTarget(%q) = %v, want ErrInvalidDestination", s, err)
		}
	}
}

func TestParseHostPortDefault(t *testing.T) {
	d, err := ParseHostPort("pypi.org")
	if err != nil {
		t.Fatal(err)
	}
	if d.Port != 443 {
		t.Fatalf("port = %d", d.Port)
	}
}

func BenchmarkParseConnectTarget(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseConnectTarget("api.github.com:443"); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzParseConnectTarget(f *testing.F) {
	f.Add("api.github.com:443")
	f.Add("[::1]:443")
	f.Add("a:1")
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseConnectTarget(s)
		if err != nil {
			if !errors.Is(err, ErrInvalidDestination) {
				t.Fatalf("error does not wrap ErrInvalidDestination: %v", err)
			}
			return
		}
		if d.Port == 0 {
			t.Fatal("accepted port 0")
		}
		again, err := ParseConnectTarget(d.String())
		if err != nil {
			t.Fatalf("reparse of %q: %v", d.String(), err)
		}
		if again != d {
			t.Fatalf("reparse differs: %+v vs %+v", again, d)
		}
	})
}
