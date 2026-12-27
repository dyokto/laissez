package identity

import (
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/spiffeid"
)

// Only identities that rest on something other than a dated credential may
// have no expiry.
func TestValidWithoutExpiry(t *testing.T) {
	id, err := spiffeid.Parse("spiffe://example.org/agent")
	if err != nil {
		t.Fatal(err)
	}
	for method, want := range map[Method]bool{
		MethodPeerCred: true, MethodRunToken: true,
		MethodX509SVID: false, MethodJWTSVID: false, MethodTokenFile: false, "": false,
	} {
		if got := (Identity{ID: id, Method: method}).Valid(time.Now()); got != want {
			t.Errorf("%q: Valid = %t, want %t", method, got, want)
		}
	}
}
