package launch

import (
	"bytes"
	"testing"
)

func FuzzGitVersion(f *testing.F) {
	f.Add([]byte("git version 2.50.1 (Apple Git-155)\n"))
	f.Add([]byte("git version 2.47.0.windows.1\r\n"))
	f.Add([]byte("git version 2.32.7\n"))
	f.Fuzz(func(t *testing.T, out []byte) {
		if checkGitVersion(out) != nil {
			return
		}
		rest, ok := bytes.CutPrefix(out, []byte("git version "))
		major, _, dot := bytes.Cut(rest, []byte("."))
		if !ok || !dot || len(major) == 0 || bytes.Trim(major, "0123456789") != nil {
			t.Fatalf("%q accepted", out)
		}
		if n := bytes.TrimLeft(major, "0"); len(n) == 0 || string(n) == "1" {
			t.Fatalf("%q accepted", out)
		}
	})
}
