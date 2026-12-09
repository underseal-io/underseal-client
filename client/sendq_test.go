package client

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"underseal.dev/client/internal/keystore/keystoretest"
)

// smallRcvBuf: a loopback listener whose connections take 32 KB at a time (SO_RCVBUF, set before listen so the
// accepted sockets inherit it).
func smallRcvBuf(t *testing.T) net.Listener {
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) { serr = setRcvBuf(fd, 32<<10) }); err != nil {
			return err
		}
		return serr
	}}
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// tlsAPIOn is tlsAPI on the listener l.
func tlsAPIOn(t *testing.T, l net.Listener, h http.HandlerFunc) *Client {
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = l
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	c, err := Open(t.TempDir(), Options{Keyring: &keystoretest.Mem{}, NoBrowser: true,
		RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestUploadAcked: upload done is when the API has the body, not when its last byte enters the local socket buffer.
// The stub reads a 16 MB body slowly (about 0.5 s) through a small receive buffer, so the body backs up in this
// side's send buffer as on a slow uplink (on loopback the receiver's buffer would take it at once) and answers 300 ms after its last
// read: the server time (first byte - upload done) is those 300 ms, not 300 ms plus the buffered tail; the hand-off
// to the OS comes earlier. On an OS without a send queue only the hand-off is known.
func TestUploadAcked(t *testing.T) {
	const size, chunk, think = 16 << 20, 1 << 20, 300 * time.Millisecond
	var lastRead atomic.Int64
	c := tlsAPIOn(t, smallRcvBuf(t), func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, chunk)
		for {
			_, err := io.ReadFull(r.Body, b)
			lastRead.Store(time.Now().UnixNano())
			if err != nil {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		time.Sleep(think)
		w.Write([]byte("{}"))
	})
	pt := &postTrace{}
	t0 := time.Now()
	if _, _, err := c.retryB(httptrace.WithClientTrace(context.Background(), pt.trace()), time.Minute, "POST", DecisionsPath,
		reqBody{b: make([]byte, size)}, map[string]string{"X-Underseal-Req": "r1"}, ""); err != nil {
		t.Fatal(err)
	}
	wrote, acked, first, noQ := pt.done()
	last := time.Unix(0, lastRead.Load())
	ms := func(a time.Time) float64 { return float64(a.Sub(t0).Microseconds()) / 1000 }
	t.Logf("handed to OS %.0f ms with %d bytes queued, acked %.0f ms, server's last read %.0f ms, first byte %.0f ms (no send queue: %v)",
		ms(wrote), pt.queued, ms(acked), ms(last), ms(first), noQ)
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		if !noQ || !acked.IsZero() {
			t.Fatalf("%s: want the hand-off only", runtime.GOOS)
		}
		return
	}
	if noQ || acked.IsZero() || acked.Before(wrote) || acked.After(last.Add(5*time.Millisecond)) {
		t.Fatalf("acked %v: want after the hand-off and by the server's last read", acked)
	}
	if server := first.Sub(acked); server < think || server > think+100*time.Millisecond {
		t.Fatalf("server %v: want the stub's %v (the hand-off would give %v)", server, think, first.Sub(wrote))
	}
}

// TestSendQueue: sendQueue counts the bytes the peer has not yet taken. A client socket with a 4 MB send buffer
// writes 2 MB to a peer that does not read (its 32 KB receive buffer fills): the write returns with most of it still
// queued here, as on a slow uplink; once the peer reads it all, the queue is 0.
func TestSendQueue(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		if _, ok := sendQueue(nil); ok {
			t.Fatal("a send queue on an OS that has none")
		}
		t.Skip("no send queue on " + runtime.GOOS)
	}
	l := smallRcvBuf(t)
	defer l.Close()
	acc := make(chan net.Conn, 1)
	go func() {
		c, _ := l.Accept()
		acc <- c
	}()
	d := net.Dialer{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		rc.Control(func(fd uintptr) { serr = setSndBuf(fd, 4<<20) })
		return serr
	}}
	c, err := d.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer := <-acc
	defer peer.Close()
	const size = 2 << 20
	if _, err := c.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	n, ok := sendQueue(c)
	t.Logf("%d of %d bytes queued after the write", n, size)
	if !ok || n < size/2 {
		t.Fatalf("queued %d of %d (ok %v): want most of it", n, size, ok)
	}
	if _, err := io.CopyN(io.Discard, peer, size); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
		if n, ok = sendQueue(c); n == 0 || time.Now().After(end) {
			break
		}
	}
	if !ok || n != 0 {
		t.Fatalf("queued %d after the peer read it all", n)
	}
}
