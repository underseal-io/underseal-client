package client

import (
	"net"

	"golang.org/x/sys/unix"
)

// sendQueue is the bytes of c still in its socket's send buffer: not yet sent or sent and not yet acknowledged
// (TCP_CONNECTION_INFO tcpi_snd_sbbytes); false when c has no TCP socket.
func sendQueue(c net.Conn) (int, bool) {
	rc := rawConn(c)
	if rc == nil {
		return 0, false
	}
	var n int
	var err error
	if cerr := rc.Control(func(fd uintptr) {
		var ti *unix.TCPConnectionInfo
		if ti, err = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO); err == nil {
			n = int(ti.Snd_sbbytes)
		}
	}); cerr != nil || err != nil {
		return 0, false
	}
	return n, true
}
