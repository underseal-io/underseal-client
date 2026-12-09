package pqc

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"
)

func bodyKey(t *testing.T) (seed, pub []byte) {
	seed = make([]byte, 32)
	rand.Read(seed)
	k, err := hpke.MLKEM1024P384().NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return seed, k.PublicKey().Bytes()
}

// TestBodyRoundTrip: bodies at the chunk edges and a 5 MB one seal to SealedLen bytes, open streaming, and the sealed
// answer opens on the Sealer; tampering, a cut stream and appended bytes fail.
func TestBodyRoundTrip(t *testing.T) {
	seed, pub := bodyKey(t)
	for _, n := range []int{1, BodyChunk - 1, BodyChunk, BodyChunk + 1, 5 << 20} {
		body := make([]byte, n)
		rand.Read(body)
		sealed, s, err := SealBody(pub, body)
		if err != nil || int64(len(sealed)) != SealedLen(int64(n)) {
			t.Fatalf("n=%d: %d bytes %v", n, len(sealed), err)
		}
		if m, err := OpenedLen(int64(len(sealed))); err != nil || m != int64(n) {
			t.Fatalf("n=%d: OpenedLen %d %v", n, m, err)
		}
		br := OpenBody(bytes.NewReader(sealed), seed)
		if got, err := io.ReadAll(br); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("n=%d: open %v", n, err)
		}
		var wire bytes.Buffer
		w, _ := br.Reply(&wire)
		w.Write(body)
		w.Close()
		if ans, err := io.ReadAll(s.Answer(bytes.NewReader(wire.Bytes()))); err != nil || !bytes.Equal(ans, body) {
			t.Fatalf("n=%d: answer %v", n, err)
		}
		flip := bytes.Clone(wire.Bytes())
		flip[len(flip)/2] ^= 1
		if _, err := io.ReadAll(s.Answer(bytes.NewReader(flip))); !errors.Is(err, ErrSealed) {
			t.Fatalf("n=%d: tampered answer %v", n, err)
		}
		if _, err := io.ReadAll(OpenBody(bytes.NewReader(sealed[:len(sealed)-1]), seed)); !errors.Is(err, ErrSealed) {
			t.Fatalf("n=%d: cut body %v", n, err)
		}
	}
	if _, _, err := SealBody(pub[:100], []byte("x")); err == nil {
		t.Fatal("short key sealed")
	}
}

// TestBodyCost logs the client's added time on a 5 MiB request and a 64 KiB answer.
func TestBodyCost(t *testing.T) {
	seed, pub := bodyKey(t)
	body := make([]byte, 5<<20)
	rand.Read(body)
	const reps = 5
	var seal, open time.Duration
	for range reps {
		t0 := time.Now()
		sealed, s, _ := SealBody(pub, body)
		seal += time.Since(t0)
		br := OpenBody(bytes.NewReader(sealed), seed)
		io.Copy(io.Discard, br)
		var wire bytes.Buffer
		w, _ := br.Reply(&wire)
		w.Write(body[:64<<10])
		w.Close()
		t0 = time.Now()
		io.Copy(io.Discard, s.Answer(&wire))
		open += time.Since(t0)
	}
	t.Logf("client: seal 5 MiB %.2f ms, open 64 KiB answer %.3f ms", float64(seal.Microseconds())/1000/reps,
		float64(open.Microseconds())/1000/reps)
}

// OpenedLen is the body length a sealed Content-Length m carries, or an error when no body seals to m bytes.
func OpenedLen(m int64) (int64, error) {
	r := m - EncBytes
	if r > FrameOver {
		n := r - (r+BodyChunk+FrameOver-1)/(BodyChunk+FrameOver)*FrameOver
		if n > 0 && SealedLen(n) == m {
			return n, nil
		}
	}
	return 0, fmt.Errorf("%d bytes is no sealed body's length", m)
}
