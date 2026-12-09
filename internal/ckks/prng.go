package ckks

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"runtime"
	"sync"
)

// Stream format v1: ChaCha20 (RFC 8439) keyed by a 32-byte seed, nonce words
// (domain, pid, sub), counter = block index.
const (
	DomCtA    = 1
	DomKeyA   = 2
	DomSecret = 3
	DomError  = 4
)

// chachaBlock is one ChaCha20 block (RFC 8439).
//
// norace, here and on the other arithmetic kernels (ntt, dft, subsetRow): each touches only what its caller hands
// it; the callers stay instrumented.
//
//go:norace
func chachaBlock(out *[16]uint32, key *[8]uint32, ctr, n0, n1, n2 uint32) {
	x0 := uint32(0x61707865)
	x1 := uint32(0x3320646E)
	x2 := uint32(0x79622D32)
	x3 := uint32(0x6B206574)
	x4 := key[0]
	x5 := key[1]
	x6 := key[2]
	x7 := key[3]
	x8 := key[4]
	x9 := key[5]
	x10 := key[6]
	x11 := key[7]
	x12 := ctr
	x13 := n0
	x14 := n1
	x15 := n2
	for i := 0; i < 10; i++ {
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 16)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 12)
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 8)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 7)
		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 16)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 12)
		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 8)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 7)
		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 16)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 12)
		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 8)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 7)
		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 16)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 12)
		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 8)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 7)
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 16)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 12)
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 8)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 7)
		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 16)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 12)
		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 8)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 7)
		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 16)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 12)
		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 8)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 7)
		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 16)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 12)
		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 8)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 7)
	}
	out[0] = x0 + 0x61707865
	out[1] = x1 + 0x3320646E
	out[2] = x2 + 0x79622D32
	out[3] = x3 + 0x6B206574
	out[4] = x4 + key[0]
	out[5] = x5 + key[1]
	out[6] = x6 + key[2]
	out[7] = x7 + key[3]
	out[8] = x8 + key[4]
	out[9] = x9 + key[5]
	out[10] = x10 + key[6]
	out[11] = x11 + key[7]
	out[12] = x12 + ctr
	out[13] = x13 + n0
	out[14] = x14 + n1
	out[15] = x15 + n2
}

func keyWords(seed []byte) *[8]uint32 {
	if len(seed) != 32 {
		panic("seed must be 32 bytes")
	}
	var k [8]uint32
	for i := range k {
		k[i] = binary.LittleEndian.Uint32(seed[4*i:])
	}
	return &k
}

// streamU64: n words from word pairs (lo, hi) of stream (key, nonce (domain, 0, sub)).
func streamU64(seed []byte, domain, sub uint32, n int) []uint64 {
	k := keyWords(seed)
	out := make([]uint64, n)
	var b [16]uint32
	for c := 0; c*8 < n; c++ {
		chachaBlock(&b, k, uint32(c), domain, 0, sub)
		for j := 0; j < 8 && c*8+j < n; j++ {
			out[c*8+j] = uint64(b[2*j]) | uint64(b[2*j+1])<<32
		}
	}
	return out
}

// ExpandUniform fills rows[r] (len N) with the uniform residues of stream (seed, (domain, pids[r], sub)) mod q_pid.
func (p *Params) ExpandUniform(seed []byte, domain, sub uint32, pids []int) [][]uint64 {
	k := keyWords(seed)
	rows := make([][]uint64, len(pids))
	parallel(len(pids), func(r int) {
		q := p.Primes[pids[r]]
		row := make([]uint64, p.N)
		var b [16]uint32
		for c := 0; c < p.N/4; c++ {
			chachaBlock(&b, k, uint32(c), domain, uint32(pids[r]), sub)
			for j := 0; j < 4; j++ {
				acc := uint64(b[4*j+3]) % q
				acc = (acc<<32 | uint64(b[4*j+2])) % q
				acc = (acc<<32 | uint64(b[4*j+1])) % q
				acc = (acc<<32 | uint64(b[4*j])) % q
				row[4*c+j] = acc
			}
		}
		rows[r] = row
	})
	return rows
}

// Rand is the client's randomness source: a master seed, BLAKE2b-derived fresh seeds.
type Rand struct {
	Master []byte
	ctr    uint64
}

// NewRand draws a master seed from the OS CSPRNG.
func NewRand() *Rand {
	m := make([]byte, 32)
	if _, err := rand.Read(m); err != nil {
		panic(err)
	}
	return &Rand{Master: m}
}

// RandFromSeed is reproducible: the key store's master seed, or a test vector.
func RandFromSeed(master []byte) *Rand {
	if len(master) != 32 {
		panic("master seed must be 32 bytes")
	}
	return &Rand{Master: append([]byte{}, master...)}
}

var person = []byte("underseal.v1")

// FreshSeed is BLAKE2b(label || ctr u64le, key = master, 32 bytes, person "underseal.v1"), ctr incremented first.
func (r *Rand) FreshSeed(label string) []byte {
	r.ctr++
	msg := make([]byte, len(label)+8)
	copy(msg, label)
	binary.LittleEndian.PutUint64(msg[len(label):], r.ctr)
	return blake2b32(r.Master, person, msg)
}

// Skip advances the seed counter by n without sampling (draws whose output is never used: dead key digits).
func (r *Rand) Skip(n int) { r.ctr += uint64(n) }

// OutMaster is the response secret's stream master: BLAKE2b("out", key = master, person).
func (r *Rand) OutMaster() []byte { return blake2b32(r.Master, person, []byte("out")) }

// Ternary is n coefficients (u64 mod 3) - 1 of a fresh "secret" seed.
func (r *Rand) Ternary(n int) []int64 {
	u := streamU64(r.FreshSeed("secret"), DomSecret, 0, n)
	out := make([]int64, n)
	for i, v := range u {
		out[i] = int64(v%3) - 1
	}
	return out
}

// Error is n samples of the 64-bit CDT discrete Gaussian (sigma 3.2, cut 6 sigma) of a fresh "error" seed.
func (r *Rand) Error(n int) []int64 {
	u := streamU64(r.FreshSeed("error"), DomError, 0, n)
	out := make([]int64, n)
	for i, v := range u {
		out[i] = cdt(v)
	}
	return out
}

func cdt(v uint64) int64 {
	c := 0
	for _, t := range cdtT {
		if v >= t {
			c++
		}
	}
	return int64(c) - cdtB
}

// errorEvery is Error's samples of seed (a FreshSeed("error")) at 0, step, 2 step, ... below n only: one ChaCha
// block each (a block holds 8 samples), so a step of 8 or more makes 1/8 or less of the stream.
func errorEvery(seed []byte, n, step int) []int64 {
	k := keyWords(seed)
	out := make([]int64, 0, (n+step-1)/step)
	var b [16]uint32
	for i := 0; i < n; i += step {
		chachaBlock(&b, k, uint32(i/8), DomError, 0, 0)
		j := i % 8
		out = append(out, cdt(uint64(b[2*j])|uint64(b[2*j+1])<<32))
	}
	return out
}

// KeyID is sha256(FreshSeed("key_id"))[:16 hex].
func (r *Rand) KeyID() string {
	h := sha256.Sum256(r.FreshSeed("key_id"))
	return hex.EncodeToString(h[:])[:16]
}

func parallel(n int, f func(i int)) {
	w := min(runtime.GOMAXPROCS(0), n)
	if w <= 1 {
		for i := 0; i < n; i++ {
			f(i)
		}
		return
	}
	var wg sync.WaitGroup
	ch := make(chan int, n)
	for i := 0; i < n; i++ {
		ch <- i
	}
	close(ch)
	for t := 0; t < w; t++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				f(i)
			}
		}()
	}
	wg.Wait()
}
