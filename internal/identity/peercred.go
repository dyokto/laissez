package identity

import (
	"fmt"
	"net"

	"github.com/dyokto/laissez/internal/spiffeid"
)

// PeerCredential is what the kernel says about the other end of a Unix
// socket.
type PeerCredential struct {
	UID uint32
	PID int32
	// Exe is the executable path of PID, or "" if it could not be read.
	Exe string
}

// LocalIdentity maps a peer to a SPIFFE ID.
type LocalIdentity struct {
	UID uint32
	// Exe, if set, must equal the peer's executable path.
	Exe string
	ID  spiffeid.ID
}

// LocalMapper resolves Unix peers to SPIFFE IDs.
type LocalMapper struct {
	byExe map[string]spiffeid.ID // key: uid + "\x00" + exe
	byUID map[uint32]spiffeid.ID
}

// NewLocalMapper builds a mapper. An entry with Exe takes precedence over a
// uid-only entry for the same uid.
func NewLocalMapper(entries []LocalIdentity) *LocalMapper {
	m := &LocalMapper{byExe: map[string]spiffeid.ID{}, byUID: map[uint32]spiffeid.ID{}}
	for _, e := range entries {
		if e.Exe == "" {
			m.byUID[e.UID] = e.ID
		} else {
			m.byExe[exeKey(e.UID, e.Exe)] = e.ID
		}
	}
	return m
}

func exeKey(uid uint32, exe string) string {
	return fmt.Sprintf("%d\x00%s", uid, exe)
}

// Resolve authenticates the peer of conn.
//
// The executable path is read after the connection is accepted, so a
// process that execs another binary after connecting is seen as the new
// binary. Mapping on uid alone does not have that race.
func (m *LocalMapper) Resolve(conn net.Conn) (Identity, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return Identity{}, fmt.Errorf("%w: not a Unix socket", ErrUnauthenticated)
	}
	cred, err := readPeerCredential(unixConn)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}
	return m.lookup(cred)
}

func (m *LocalMapper) lookup(cred PeerCredential) (Identity, error) {
	if cred.Exe != "" {
		if id, ok := m.byExe[exeKey(cred.UID, cred.Exe)]; ok {
			return Identity{ID: id, Method: MethodPeerCred}, nil
		}
	}
	if id, ok := m.byUID[cred.UID]; ok {
		return Identity{ID: id, Method: MethodPeerCred}, nil
	}
	return Identity{}, fmt.Errorf("%w: no local identity for uid %d", ErrUnauthenticated, cred.UID)
}
