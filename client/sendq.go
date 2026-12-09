package client

import (
	"net"
	"net/http/httptrace"
	"sync"
	"syscall"
	"time"
)

// postTrace times the streamed POST for --timing and timing_s (decide.go postMarks). httptrace's WroteRequest fires
// when the last body byte enters the local socket buffer: on a slow uplink seconds before it reaches the API. So after it, drain polls the connection's send queue (bytes written but
// not yet acknowledged by the peer, sendQueue: darwin TCP_CONNECTION_INFO, linux SIOCOUTQ) until it is empty: the
// moment the peer (the TLS end, or an HTTPS proxy's tunnel) has every byte. Where the OS gives no send queue
// (windows), only the hand-off to the OS is known and no server time is computed from it.
type postTrace struct {
	mu     sync.Mutex
	conn   net.Conn
	wrote  time.Time // the last body byte handed to the OS (WroteRequest)
	acked  time.Time // the send queue empty after wrote: the last byte acknowledged by the peer
	first  time.Time // the first response byte
	queued int       // the send queue at the hand-off (the first poll): what WroteRequest alone would count as server time
	noQ    bool      // this OS or connection gives no send queue
	closed bool
	wg     sync.WaitGroup
}

// pollMax bounds the drain's poll interval: its error on the acked mark (one getsockopt or ioctl a poll).
const pollMax = time.Millisecond

func (p *postTrace) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) { // a new attempt (retryB): its marks only
			p.mu.Lock()
			p.conn, p.wrote, p.acked, p.first = i.Conn, time.Time{}, time.Time{}, time.Time{}
			p.mu.Unlock()
		},
		WroteRequest: func(i httptrace.WroteRequestInfo) {
			if i.Err != nil {
				return
			}
			now := time.Now()
			p.mu.Lock()
			defer p.mu.Unlock()
			p.wrote, p.acked = now, time.Time{}
			if p.closed || p.conn == nil {
				return
			}
			p.wg.Add(1)
			go p.drain(p.conn, now)
		},
		GotFirstResponseByte: func() {
			p.mu.Lock()
			p.first = time.Now()
			p.mu.Unlock()
		},
	}
}

// drain polls c's send queue from wrote until it is empty (acked), a response byte arrives (the queue then left as
// not known: the server answered before it had the body), a newer attempt starts or the trace is closed.
func (p *postTrace) drain(c net.Conn, wrote time.Time) {
	defer p.wg.Done()
	for wait := 50 * time.Microsecond; ; wait = min(2*wait, pollMax) {
		n, ok := sendQueue(c)
		now := time.Now()
		p.mu.Lock()
		if wait == 50*time.Microsecond && p.wrote == wrote {
			p.queued = n
		}
		switch {
		case p.wrote != wrote || p.closed:
		case !ok:
			p.noQ = true
		case n == 0:
			p.acked = now
			if !p.first.IsZero() && p.first.Before(now) { // emptied between the last poll and the answer
				p.acked = p.first
			}
		case p.first.IsZero():
			p.mu.Unlock()
			time.Sleep(wait)
			continue
		}
		p.mu.Unlock()
		return
	}
}

// done stops the drain and returns the marks (zero: did not happen or not known; noQ: no send queue here).
func (p *postTrace) done() (wrote, acked, first time.Time, noQ bool) {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.wg.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.wrote, p.acked, p.first, p.noQ
}

// rawConn is the TCP connection under c (TLS, then an HTTPS proxy tunnel's own conn if any): nil when there is none.
func rawConn(c net.Conn) syscall.RawConn {
	for {
		u, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		c = u.NetConn()
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return nil
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return nil
	}
	return rc
}
