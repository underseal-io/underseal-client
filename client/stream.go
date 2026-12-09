package client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"underseal.dev/client/internal/ckks"
	"underseal.dev/client/internal/pqc"
)

// The score POST is streamed: its Content-Length is known once the seeds are drawn, so the request starts then and
// each ciphertext goes out sealed as soon as it is encrypted; encryption and upload overlap. A refusal that comes
// back early ends the request, and the ciphertexts not yet begun are never computed. The bytes sent are the same
// as the unstreamed body's (TestStreamSame).

// reqBody is a request body: bytes b, or s, a stream still being made (every reader starts at its first byte).
type reqBody struct {
	b []byte
	s *stream
}

func (r reqBody) open() io.Reader {
	if r.s != nil {
		return r.s.reader()
	}
	return bytes.NewReader(r.b)
}

func (r reqBody) len() int {
	if r.s != nil {
		return r.s.n
	}
	return len(r.b)
}

// errStopped: the request ended before its body was made (stream.stop).
var errStopped = errors.New("request ended: encryption stopped")

// stream is the sealed body as it is made: n bytes in all (known before the first ciphertext), b those made so far.
// Readers block for more until it is finished (finish) or stopped (stop); writes after stop fail, which stops the
// encryption. The whole body stays in b, so a re-send reads it again from the start.
type stream struct {
	mu      sync.Mutex
	cond    *sync.Cond
	n       int
	b       []byte
	inner   bytes.Buffer // the body before sealing (underseal verify)
	done    bool
	made    time.Time // when the whole body was made (finish without an error)
	err     error
	stopped bool
	ended   chan struct{} // closed when the producer has returned
	sl      *pqc.Sealer
}

func (s *stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return 0, errStopped
	}
	s.b = append(s.b, p...)
	s.cond.Broadcast()
	return len(p), nil
}

func (s *stream) finish(err error) {
	s.mu.Lock()
	s.done, s.err = true, err
	if err == nil {
		s.made = time.Now()
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

// stop ends the encryption (its next write fails) and every reader; it waits for the producer to return.
func (s *stream) stop() {
	s.mu.Lock()
	s.stopped = true
	s.cond.Broadcast()
	s.mu.Unlock()
	<-s.ended
}

// wait waits for the producer and returns the sealed bytes made, the inner body and the producer's error.
func (s *stream) wait() (wire, body []byte, err error) {
	<-s.ended
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b, s.inner.Bytes(), s.err
}

type streamReader struct {
	s   *stream
	off int
}

func (s *stream) reader() io.Reader { return &streamReader{s: s} }

func (r *streamReader) Read(p []byte) (int, error) {
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for r.off == len(s.b) && !s.done && !s.stopped {
		s.cond.Wait()
	}
	switch {
	case r.off < len(s.b) && !s.stopped:
		n := copy(p, s.b[r.off:])
		r.off += n
		return n, nil
	case s.stopped:
		return 0, errStopped
	case s.err != nil:
		return 0, s.err
	}
	return 0, io.EOF
}

// innerTee writes the inner body to the sealer and keeps a copy (stream.inner, under the lock it shares with b).
type innerTee struct {
	s *stream
	w io.Writer
}

func (t innerTee) Write(p []byte) (int, error) {
	t.s.mu.Lock()
	t.s.inner.Write(p)
	t.s.mu.Unlock()
	return t.w.Write(p)
}

// sealStream starts encrypting in (the plan's layout, level and scale) behind the sealed question q, sealed to the
// question key qk, and returns once the body's length is known (before any ciphertext is computed). The body is
// scoreBody(q, payload) sealed with pqc.SealTo: the same bytes SealBody(scoreBody(q, encrypt's payload)) would be from
// the same randomness. An error before the length is known is returned (the producer has ended).
func sealStream(sk *ckks.SecretKey, m *Plan, in *input, q, qk []byte, r *ckks.Rand) (*stream, error) {
	s := &stream{ended: make(chan struct{})}
	s.cond = sync.NewCond(&s.mu)
	sized := make(chan struct{})
	var once sync.Once
	go func() {
		defer close(s.ended)
		defer once.Do(func() { close(sized) })
		sw, sl, err := pqc.SealTo(qk, s)
		if err != nil {
			s.finish(err)
			return
		}
		s.sl = sl
		w := innerTee{s, sw}
		start := func(n int) error {
			s.mu.Lock()
			s.n = int(pqc.SealedLen(int64(4 + len(q) + n)))
			s.b = append(make([]byte, 0, s.n), s.b...)
			s.mu.Unlock()
			once.Do(func() { close(sized) })
			_, err := w.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(q))))
			if err == nil {
				_, err = w.Write(q)
			}
			return err
		}
		err = sk.EncryptInputTo(r, in.encs, m.Layout, len(in.encs), in.wire, m.InLevel, m.InScale, in.k, start, w)
		if err == nil {
			err = sw.Close()
		}
		s.finish(err)
	}()
	<-sized
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	if n == 0 {
		_, _, err := s.wait()
		return nil, err
	}
	return s, nil
}
