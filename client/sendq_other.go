//go:build !darwin && !linux

package client

import "net"

// sendQueue: this OS's send queue is not read (windows has SIO_TCP_INFO, not wired): only the hand-off to the OS is
// timed.
func sendQueue(net.Conn) (int, bool) { return 0, false }
