package launch

import (
	"strings"
	"testing"
)

func FuzzSSHHostname(f *testing.F) {
	f.Add([]byte("user git\nhostname GitHub.com.\nport 22\n"))
	f.Add([]byte("hostname \n"))
	f.Add([]byte("proxycommand hostname github.com\n"))
	f.Fuzz(func(t *testing.T, out []byte) {
		host := sshHostname(out)
		if host != strings.ToLower(host) || strings.HasSuffix(host, ".") ||
			strings.Contains(host, "\n") {
			t.Fatalf("host %q is not normalised", host)
		}
	})
}
