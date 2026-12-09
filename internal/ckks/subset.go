package ckks

import (
	"io"
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"
)

// The input encryption. Same bytes as encrypting each coefficient vector in full and keeping the wire subset, computed
// with exact modular algebra (TestEncryptInputSame):
//   - c0 = NTT(m + e) - a ŝ in NTT form, and the wire keeps INTT(c0) at coefficients j = 0 mod 2^k only, so
//     wire_j = (m + e)_j - INTT(a ŝ)_j: no forward NTT, and m + e is needed at the subset only.
//   - INTT(x)_j for j = 2^k t only: the NTT slots are in bit-reversed order, so the 2^k slots whose roots share a
//     2^k-th power are one contiguous block. Summing each block gives the evaluations of the subset polynomial at the
//     2N/2^k-th roots, and an inverse NTT of size N >> k with root r^(2^k) (in the same bit-reversed order) gives its
//     coefficients, times 2^-k: N mults and a 1024-point transform instead of a 65536-point one.
//   - a is never stored: each ChaCha block's residues are multiplied into their block sum as they are drawn.
//   - ciphertexts run in parallel on all cores (the draws from r stay in EncryptCoeffs' order: same seeds).

// subsetTab is prime pid's size N >> k table (root r^(2^k) of the full table's r), built on first use.
func (p *Params) subsetTab(k, pid int) *nttTable {
	p.subMu.Lock()
	defer p.subMu.Unlock()
	if p.subTabs == nil {
		p.subTabs = map[int][]*nttTable{}
	}
	if p.subTabs[k] == nil {
		p.subTabs[k] = make([]*nttTable, len(p.Primes))
	}
	if t := p.subTabs[k][pid]; t != nil {
		return t
	}
	n, q := p.N>>k, p.Primes[pid]
	t := newNTTTableRoot(q, powMod(primitiveRoot2N(q, p.N), uint64(1)<<k, q), n, bits.Len(uint(n))-1)
	p.subTabs[k][pid] = &t
	return &t
}

// subsetRow is one prime's wire row: (me - INTT(a ŝ)) at coefficients j = 0 mod 2^k, a from stream (seed, pid).
// (norace: see chachaBlock)
//
//go:norace
func (sk *SecretKey) subsetRow(key *[8]uint32, me []int64, pid, k int, st *nttTable, out []uint64) {
	p := sk.P
	t := p.tab(pid)
	q, bar := t.q, t.bar
	red := func(x uint64) uint64 { // x mod q for x < 2^64 - 3q (Barrett, exact)
		h, _ := bits.Mul64(x, bar)
		r := x - h*q
		for r >= q {
			r -= q
		}
		return r
	}
	s := sk.ntt(pid)
	blk := 1 << k
	g := out // the block sums, then their transform
	var b [16]uint32
	var acc uint64
	for c := 0; c < p.N/4; c++ {
		chachaBlock(&b, key, uint32(c), DomCtA, uint32(pid), 0)
		for j := 0; j < 4; j++ {
			v := red(uint64(b[4*j+3]))
			v = red(v<<32 | uint64(b[4*j+2]))
			v = red(v<<32 | uint64(b[4*j+1]))
			v = red(v<<32 | uint64(b[4*j]))
			i := 4*c + j
			acc += t.mulB(v, s[i]) // < 2^31 each: a block of 2^k <= 2^32 terms fits
			if (i+1)&(blk-1) == 0 {
				g[i>>k] = red(acc)
				acc = 0
			}
		}
	}
	st.inverse(g)
	inv := powMod(uint64(blk), q-2, q) // 2^-k
	for m := range g {
		v := me[m<<k] % int64(q)
		if v < 0 {
			v += int64(q)
		}
		g[m] = (uint64(v) + q - t.mulB(g[m], inv)) % q
	}
}

// EncryptInput encrypts each coefficient vector (EncodeCoeffs) at level and returns the seeds and each ciphertext's
// packed wire array (PackRows of its subset rows), as EncryptCoeffs + Payload would. Ciphertext i's array is passed to
// done(i, array) as soon as it is ready (from any goroutine; nil: none). Draws from r in EncryptCoeffs' order.
func (sk *SecretKey) EncryptInput(r *Rand, ms [][]int64, level, subsetK int, done func(int, []byte)) (seeds [][]byte, arrs [][]byte) {
	return sk.encryptInput(r, ms, level, subsetK, nil, func(i int, a []byte) bool {
		if done != nil {
			done(i, a)
		}
		return true
	})
}

// EncryptInputTo writes InputPayload's bytes to w as they are made (a request body streamed while it is encrypted):
// start(n) gets the payload's length once the seeds are drawn, before any ciphertext is computed; then w gets the
// frames header and each ciphertext's array in order. A write error (or start's) stops the encryption: the
// ciphertexts not yet begun are not computed, and the error is returned. Same bytes as EncryptInput + InputPayload.
func (sk *SecretKey) EncryptInputTo(r *Rand, ms [][]int64, layout string, k int, scans []int, level int, scale float64,
	subsetK int, start func(n int) error, w io.Writer) error {
	p := sk.P
	widths := p.PrimeBits(p.LevelPids(level))
	arrLen := 0
	for _, b := range widths {
		arrLen += ((p.N>>subsetK)*b + 7) / 8
	}
	var (
		mu   sync.Mutex
		err  error
		next int
		got  = make([][]byte, len(ms))
	)
	ready := func(seeds [][]byte) bool {
		specs := make([]Array, len(seeds))
		for i := range specs {
			specs[i] = Array{"|u1", []int{arrLen}, nil}
		}
		head := FramesDump(p.inputMeta(layout, k, scans, seeds, level, scale), specs)
		if err = start(len(head) + arrLen*len(ms)); err == nil {
			_, err = w.Write(head)
		}
		return err == nil
	}
	sk.encryptInput(r, ms, level, subsetK, ready, func(i int, a []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		got[i] = a
		for ; err == nil && next < len(got) && got[next] != nil; next++ { // in order: the ones before it are written
			_, err = w.Write(got[next])
			got[next] = nil
		}
		return err == nil
	})
	return err
}

// encryptInput is EncryptInput: ready(seeds) (nil: none) once every seed is drawn and before any ciphertext is
// computed; done(i, array) as each is ready. Either returning false stops it (ciphertexts not begun are skipped).
func (sk *SecretKey) encryptInput(r *Rand, ms [][]int64, level, subsetK int, ready func([][]byte) bool, done func(int, []byte) bool) (seeds [][]byte, arrs [][]byte) {
	p := sk.P
	pids := p.LevelPids(level)
	widths := p.PrimeBits(pids)
	st := make([]*nttTable, len(pids))
	for x, pid := range pids {
		st[x] = p.subsetTab(subsetK, pid)
	}
	n := p.N >> subsetK
	seeds = make([][]byte, len(ms))
	es := make([][]byte, len(ms)) // each error's seed: Error expands it; only the subset's samples are made (errorEvery)
	for i := range ms {
		seeds[i] = r.FreshSeed("ct_a")
		es[i] = r.FreshSeed("error")
	}
	var stop atomic.Bool
	if ready != nil && !ready(seeds) {
		stop.Store(true)
	}
	arrs = make([][]byte, len(ms))
	type job struct{ i, x int }
	jobs := make(chan job, len(ms)*len(pids))
	for i := range ms {
		for x := range pids {
			jobs <- job{i, x}
		}
	}
	close(jobs)
	rows := make([][][]uint64, len(ms))
	left := make([]int32, len(ms))
	var mu sync.Mutex
	for i := range ms {
		rows[i] = make([][]uint64, len(pids))
		left[i] = int32(len(pids))
	}
	mes := make([][]int64, len(ms))
	var meOnce = make([]sync.Once, len(ms))
	var wg sync.WaitGroup
	for w := 0; w < min(runtime.GOMAXPROCS(0), len(ms)*len(pids)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if stop.Load() {
					continue
				}
				meOnce[j.i].Do(func() {
					me := make([]int64, n<<subsetK)
					for x, e := range errorEvery(es[j.i], p.N, 1<<subsetK) {
						me[x<<subsetK] = ms[j.i][x<<subsetK] + e
					}
					mes[j.i] = me
				})
				row := make([]uint64, n)
				sk.subsetRow(keyWords(seeds[j.i]), mes[j.i], pids[j.x], subsetK, st[j.x], row)
				mu.Lock()
				rows[j.i][j.x] = row
				left[j.i]--
				last := left[j.i] == 0
				mu.Unlock()
				if last {
					arrs[j.i] = PackRows(rows[j.i], widths)
					rows[j.i], mes[j.i] = nil, nil
					if !done(j.i, arrs[j.i]) {
						stop.Store(true)
					}
				}
			}
		}()
	}
	wg.Wait()
	return seeds, arrs
}

// InputPayload is Payload from EncryptInput's seeds and arrays (every ciphertext at level and scale).
func (p *Params) InputPayload(layout string, k int, scans []int, seeds, arrs [][]byte, level int, scale float64, subsetK int) []byte {
	return FramesDump(p.inputMeta(layout, k, scans, seeds, level, scale), u8arrays(arrs))
}
