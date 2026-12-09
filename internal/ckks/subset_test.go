package ckks

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"sync/atomic"
	"testing"
)

// TestEncryptInputSame: the fast input encryption (subset.go) writes the same payload bytes as EncryptCoeffs then
// Payload from the same randomness, on the device preset and a small one, at the full and a lower level.
func TestEncryptInputSame(t *testing.T) {
	for _, tc := range []struct {
		preset   string
		level, k int
	}{{"h16-g20-a31-l22", 22, 6}, {"h16-g20-a31-l22", 3, 6}, {"test-n12", 2, 3}} {
		p, err := Preset(tc.preset)
		if err != nil {
			t.Fatal(err)
		}
		if tc.level > p.NQ-1 {
			tc.level = p.NQ - 1
		}
		master := bytes.Repeat([]byte{7}, 32)
		sk := Keygen(p, master)
		rng := rand.New(rand.NewPCG(1, 2))
		var ms [][]int64
		for range 3 {
			v := make([]complex128, p.Slots)
			for i := range v {
				v[i] = complex(rng.Float64()*2-1, 0)
			}
			m, err := p.EncodeCoeffs(v, float64(uint64(1)<<30))
			if err != nil {
				t.Fatal(err)
			}
			ms = append(ms, m)
		}
		r1, r2 := RandFromSeed(bytes.Repeat([]byte{9}, 32)), RandFromSeed(bytes.Repeat([]byte{9}, 32))
		var cts []Ciphertext
		for _, m := range ms {
			cts = append(cts, sk.EncryptCoeffs(r1, m, tc.level, 1<<30))
		}
		want := p.Payload(DigitLayout, 3, []int{3}, cts, tc.k)
		var got atomic.Int32 // done runs on the workers
		seeds, arrs := sk.EncryptInput(r2, ms, tc.level, tc.k, func(int, []byte) { got.Add(1) })
		if b := p.InputPayload(DigitLayout, 3, []int{3}, seeds, arrs, tc.level, 1<<30, tc.k); !bytes.Equal(b, want) || got.Load() != 3 {
			t.Fatalf("%s level %d: fast payload differs (%d vs %d bytes, %d done)", tc.preset, tc.level, len(b), len(want), got.Load())
		}
		// streamed: the same bytes, the length told before the first ciphertext; a write error stops it
		var buf bytes.Buffer
		n := -1
		err = sk.EncryptInputTo(RandFromSeed(bytes.Repeat([]byte{9}, 32)), ms, DigitLayout, 3, []int{3}, tc.level, 1<<30, tc.k,
			func(m int) error { n = m; return nil }, &buf)
		if err != nil || !bytes.Equal(buf.Bytes(), want) || n != len(want) {
			t.Fatalf("%s level %d: streamed payload differs (%v, %d/%d bytes, told %d)", tc.preset, tc.level, err, buf.Len(), len(want), n)
		}
		lim := &limitW{n: n - 1}
		if err := sk.EncryptInputTo(RandFromSeed(bytes.Repeat([]byte{9}, 32)), ms, DigitLayout, 3, []int{3}, tc.level, 1<<30, tc.k,
			func(int) error { return nil }, lim); err != errFull {
			t.Fatalf("a failed write: %v", err)
		}
	}
}

type limitW struct{ n int }

var errFull = errors.New("full")

func (l *limitW) Write(p []byte) (int, error) {
	if len(p) > l.n {
		return 0, errFull
	}
	l.n -= len(p)
	return len(p), nil
}

// TestChaChaRFC8439: chachaBlock (the register version) on RFC 8439 section 2.3.2's test vector.
func TestChaChaRFC8439(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	var out [16]uint32
	chachaBlock(&out, keyWords(seed), 1, 0x09000000, 0x4a000000, 0)
	want := [16]uint32{0xe4e7f110, 0x15593bd1, 0x1fdd0f50, 0xc47120a3, 0xc7f4d1c7, 0x0368c033, 0x9aaa2204, 0x4e6cd4c3,
		0x466482d2, 0x09aa9f07, 0x05d7c214, 0xa2028bd9, 0xd19c12b5, 0xb94e16de, 0xe883d0cb, 0x4e3c50a2}
	if out != want {
		t.Fatalf("chacha block %08x, want %08x", out, want)
	}
}
