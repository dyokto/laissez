//go:build darwin

package identity

import (
	"bytes"
	"fmt"
	"math"
	"net"

	"golang.org/x/sys/unix"
)

// readPeerCredential reads LOCAL_PEERCRED and LOCAL_PEERPID (unix(4)) and
// resolves the executable through the kern.procargs2 sysctl.
func readPeerCredential(conn *net.UnixConn) (PeerCredential, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCredential{}, fmt.Errorf("peer credentials: %w", err)
	}
	var xucred *unix.Xucred
	var pid int
	var credErr, pidErr error
	err = raw.Control(func(fd uintptr) {
		xucred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		pid, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	})
	if err != nil {
		return PeerCredential{}, fmt.Errorf("peer credentials: %w", err)
	}
	if credErr != nil {
		return PeerCredential{}, fmt.Errorf("LOCAL_PEERCRED: %w", credErr)
	}
	if pidErr != nil {
		return PeerCredential{}, fmt.Errorf("LOCAL_PEERPID: %w", pidErr)
	}
	if pid < 0 || pid > math.MaxInt32 {
		return PeerCredential{}, fmt.Errorf("LOCAL_PEERPID: pid %d out of range", pid)
	}
	cred := PeerCredential{UID: xucred.Uid, PID: int32(pid)}
	cred.Exe = executablePath(pid)
	return cred, nil
}

// executablePath reads the exec path from kern.procargs2: a 32-bit argc
// followed by the NUL-terminated executable path.
func executablePath(pid int) string {
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(buf) < 4 {
		return ""
	}
	path := buf[4:]
	if i := bytes.IndexByte(path, 0); i >= 0 {
		return string(path[:i])
	}
	return ""
}
