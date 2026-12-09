package client

import (
	"net"

	"golang.org/x/sys/unix"
)

// sendQueue is the bytes of c not yet acknowledged by the peer, sent or not (SIOCOUTQ); false when c has no TCP
// socket.
func sendQueue(c net.Conn) (int, bool) {
	rc := rawConn(c)
	if rc == nil {
		return 0, false
	}
	var n int
	var err error
	if cerr := rc.Control(func(fd uintptr) { n, err = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ) }); cerr != nil || err != nil {
		return 0, false
	}
	return n, true
}
