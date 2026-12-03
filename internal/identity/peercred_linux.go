//go:build linux

package identity

import (
	"fmt"
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// readPeerCredential reads SO_PEERCRED (socket(7), unix(7)) and resolves
// the executable through /proc/<pid>/exe (proc(5)).
func readPeerCredential(conn *net.UnixConn) (PeerCredential, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCredential{}, fmt.Errorf("peer credentials: %w", err)
	}
	var ucred *unix.Ucred
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil {
		return PeerCredential{}, fmt.Errorf("peer credentials: %w", err)
	}
	if sockErr != nil {
		return PeerCredential{}, fmt.Errorf("SO_PEERCRED: %w", sockErr)
	}
	cred := PeerCredential{UID: ucred.Uid, PID: ucred.Pid}
	if exe, err := os.Readlink("/proc/" + strconv.Itoa(int(ucred.Pid)) + "/exe"); err == nil {
		cred.Exe = exe
	}
	return cred, nil
}
