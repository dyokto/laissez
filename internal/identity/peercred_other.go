//go:build !linux && !darwin

package identity

import (
	"errors"
	"net"
)

// readPeerCredential fails closed on platforms without an implementation.
func readPeerCredential(*net.UnixConn) (PeerCredential, error) {
	return PeerCredential{}, errors.New("peer credentials not supported on this platform")
}
