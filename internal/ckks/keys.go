package ckks

import (
	"encoding/hex"
	"math/bits"
	"sort"
	"strconv"
	"sync"
)

// SecretKey is the client's secret (never leaves the client): ternary s, its NTT form over every QP prime, and the
// response secret s' (dimension OutDim, embedded at stride N / OutDim).
type SecretKey struct {
	P       *Params
	Coeffs  []int64
	nttRows [][]uint64  // [QP pids][N]: s in NTT form, each prime's row made on first use (ntt)
	nttOnce []sync.Once // per prime
	Out     []int64     // [N] embedding of s'
	KeyID   string
	rand    *Rand // the master stream: server key draws continue it (deterministic per master)
	out     *Rand // the response secret's stream
}

// ntt is s in NTT form at prime pid (made on first use: a request needs only its level's primes).
func (sk *SecretKey) ntt(pid int) []uint64 {
	sk.nttOnce[pid].Do(func() {
		row := sk.P.ToRNS(sk.Coeffs, pid)
		sk.P.NTT(row, pid)
		sk.nttRows[pid] = row
	})
	return sk.nttRows[pid]
}

// Keygen: Rand(master) ternary (ctr 1), the response secret on Rand(out master) (ctr 1), key_id (ctr 2).
func Keygen(p *Params, master []byte) *SecretKey {
	r := RandFromSeed(master)
	sk := &SecretKey{P: p, rand: r}
	sk.Coeffs = r.Ternary(p.N)
	sk.nttRows = make([][]uint64, len(p.Primes))
	sk.nttOnce = make([]sync.Once, len(p.Primes))
	sk.out = RandFromSeed(r.OutMaster())
	n := p.OutDim()
	so := sk.out.Ternary(n)
	sk.Out = make([]int64, p.N)
	for i, v := range so {
		sk.Out[i*(p.N/n)] = v
	}
	sk.KeyID = r.KeyID()
	return sk
}

// KeyMeta is one switching key's wire meta, in wire key order.
type KeyMeta struct {
	Step    any // "relin" or the rotation step
	Galois  any // nil (relin) or the Galois element
	Seed    string
	Top     int
	Rows    []int
	Digits  []int
	NDigits int
}

func (m KeyMeta) json() *jobj {
	return obj("step", m.Step, "galois", m.Galois, "seed", m.Seed, "top", m.Top, "rows", m.Rows, "digits", m.Digits,
		"n_digits", m.NDigits)
}

// switchingKey is one switching key cut to top, returning its wire parts: only live digits' rows are
// computed; dead digits still consume their error seed (the draws are the same with or without a top).
func (sk *SecretKey) switchingKey(sFrom [][]uint64, top int) (seed []byte, rows []int, digs []int, packed [][]byte) {
	p, r := sk.P, sk.rand
	seed = r.FreshSeed("key_a")
	rows, digs = p.KeyLive(top)
	live := map[int]bool{}
	for _, d := range digs {
		live[d] = true
	}
	maxN := 0
	for _, i := range digs {
		maxN = max(maxN, p.KeyDigitSpecial(top, i))
	}
	pos := append(append([]int{}, rows...), p.PPids()[:maxN]...)
	for i, digit := range p.KeyDigitsAt(top) {
		if !live[i] {
			r.Skip(1) // rand.error(p): its fresh seed, never used
			continue
		}
		ni := p.KeyDigitSpecial(top, i)
		di := pos[:len(rows)+ni]
		a := p.ExpandUniform(seed, DomKeyA, uint32(i), di) // row r of the full expansion only depends on its pid
		e := r.Error(p.N)
		inDigit := map[int]bool{}
		for _, j := range digit {
			inDigit[j] = true
		}
		b := make([][]uint64, len(di))
		parallel(len(di), func(x int) {
			j := di[x]
			t := p.tab(j)
			q := t.q
			row := p.ToRNS(e, j)
			t.forward(row)
			g := uint64(0)
			if inDigit[j] {
				g = 1
				for _, pj := range p.PPids()[:ni] {
					g = t.mulB(g, p.Primes[pj]%q)
				}
			}
			s, sf, ar := sk.ntt(j), sFrom[j], a[x]
			for c := 0; c < p.N; c++ {
				v := row[c] + q - t.mulB(ar[c], s[c])
				if g != 0 {
					v += t.mulB(sf[c], g)
				}
				row[c] = v % q
			}
			b[x] = row
		})
		packed = append(packed, PackRows(b, p.PrimeBits(di)))
	}
	return seed, pos, digs, packed
}

// WireOrder is the names a server key's parts are written in: order (the public plan's "order") kept to the keys the
// set has, then any key it misses (the relin key first, then the steps sorted). Names are "relin" and the step.
func WireOrder(order []string, steps []int) []string {
	have := map[string]bool{"relin": true}
	for _, s := range steps {
		have[strconv.Itoa(s)] = true
	}
	var out []string
	in := map[string]bool{}
	for _, n := range order {
		if n != "relin" {
			s, err := strconv.Atoi(n)
			if err != nil {
				continue // not a key name: never in the set
			}
			n = strconv.Itoa(s)
		}
		if have[n] && !in[n] {
			out, in[n] = append(out, n), true
		}
	}
	if !in["relin"] {
		out, in["relin"] = append([]string{"relin"}, out...), true
	}
	sorted := append([]int(nil), steps...)
	sort.Ints(sorted)
	for _, s := range sorted {
		if n := strconv.Itoa(s); !in[n] {
			out, in[n] = append(out, n), true
		}
	}
	return out
}

// ServerKey is the server key file: the relin key cut to relinTop and the rotation keys {step: top}, drawn in
// step order then relin, written in WireOrder(order, steps), then the output key. order nil:
// relin first, then the steps sorted. Returns frames bytes.
func (sk *SecretKey) ServerKey(preset string, tops map[int]int, relinTop int, order []string) []byte {
	p := sk.P
	steps := make([]int, 0, len(tops))
	for s := range tops {
		steps = append(steps, s)
	}
	sort.Ints(steps)
	type part struct {
		meta KeyMeta
		arrs [][]byte
	}
	parts := map[string]part{}
	for _, s := range steps {
		g := p.GaloisElement(s)
		perm := p.GaloisPerm(g)
		sg := make([][]uint64, len(p.Primes))
		parallel(len(p.Primes), func(j int) {
			row, s := make([]uint64, p.N), sk.ntt(j)
			for k, x := range perm {
				row[k] = s[x]
			}
			sg[j] = row
		})
		seed, rows, digs, arrs := sk.switchingKey(sg, tops[s])
		parts[strconv.Itoa(s)] = part{KeyMeta{s, g, hex.EncodeToString(seed), tops[s], rows, digs, len(p.KeyDigitsAt(tops[s]))}, arrs}
	}
	s2 := make([][]uint64, len(p.Primes))
	parallel(len(p.Primes), func(j int) {
		t := p.tab(j)
		row := make([]uint64, p.N)
		for c, v := range sk.ntt(j) { // the row once
			row[c] = t.mulB(v, v)
		}
		s2[j] = row
	})
	seed, rows, digs, arrs := sk.switchingKey(s2, relinTop)
	parts["relin"] = part{KeyMeta{"relin", nil, hex.EncodeToString(seed), relinTop, rows, digs, len(p.KeyDigitsAt(relinTop))}, arrs}
	var metas []any
	var all [][]byte
	for _, n := range WireOrder(order, steps) {
		pt := parts[n]
		metas = append(metas, pt.meta.json())
		all = append(all, pt.arrs...)
	}
	oseed, oarrs := sk.OutKey()
	all = append(all, oarrs...)
	meta := obj("preset", preset, "key_id", sk.KeyID, "keys", metas, "out", obj("seed", hex.EncodeToString(oseed), "n_digits", len(oarrs)))
	return FramesDump(meta, u8arrays(all))
}

// OutKey is the output key on the response stream: digits (j, k) for j in level-1 pids, k < ceil(bits(q_j) / 16),
// b = e - a s' + s (p_0 2^(16k) mod q_j) over E = (q_0, q_1, p_0). Returns (seed, packed b per digit). Deterministic
// per master (the response stream is used for nothing else), so it doubles as the device's public identity key.
func (sk *SecretKey) OutKey() ([]byte, [][]byte) {
	p := sk.P
	r := &Rand{Master: sk.out.Master, ctr: sk.out.ctr} // a copy: the out key is the same on every call
	E := p.OutPids()
	so := p.nttOf(sk.Out, E)
	pp := p.Primes[E[len(E)-1]]
	seed := r.FreshSeed("key_a")
	var out [][]byte
	i := 0
	for _, j := range p.LevelPids(1) {
		for k := 0; k < (bits.Len64(p.Primes[j])+OutDigitBits-1)/OutDigitBits; k++ {
			a := p.ExpandUniform(seed, DomKeyA, uint32(i), E)
			e := r.Error(p.N)
			b := make([][]uint64, len(E))
			for x, pid := range E {
				t := p.tab(pid)
				q := t.q
				row := p.ToRNS(e, pid)
				t.forward(row)
				g := uint64(0)
				if pid == j {
					g = pp % q
					for z := 0; z < OutDigitBits*k; z++ {
						g = g * 2 % q
					}
				}
				s := sk.ntt(pid)
				for c := 0; c < p.N; c++ {
					v := row[c] + q - t.mulB(a[x][c], so[x][c])
					if g != 0 {
						v += t.mulB(s[c], g)
					}
					row[c] = v % q
				}
				b[x] = row
			}
			out = append(out, PackRows(b, p.PrimeBits(E)))
			i++
		}
	}
	return seed, out
}

// Ciphertext is a fresh seeded ciphertext: c0 over level pids, the seed of c1 = a.
type Ciphertext struct {
	C0    [][]uint64
	Seed  []byte
	Level int
	Scale float64
}

func (p *Params) inputMeta(layout string, k int, scans []int, seeds [][]byte, level int, scale float64) any {
	var metas []any
	for _, s := range seeds {
		metas = append(metas, obj("seed", hex.EncodeToString(s), "level", level, "scale", scale))
	}
	return payloadMeta(layout, k, scans, metas)
}

func payloadMeta(layout string, k int, scans []int, metas []any) any {
	kv := []any{"k", k, "layout", layout}
	if len(scans) > 1 {
		kv = append(kv, "scans", scans)
	}
	return obj(append(kv, "cts", metas)...)
}

// PublicID is the device's public identity bytes: the output (response) key in its server-key wire form, framed
// with the preset and seed. It is part of every server key this device registers (its "out" part),
// it is the same for every key set and model plan, and it is deterministic per master and preset, so its SHA-256 is
// the key fingerprint (the key image). The server recomputes it from any registered server key's out part.
func (sk *SecretKey) PublicID(preset string) []byte {
	seed, arrs := sk.OutKey()
	return FramesDump(obj("preset", preset, "out", obj("seed", hex.EncodeToString(seed), "n_digits", len(arrs))), u8arrays(arrs))
}

// Wipe zeroes the secret material held in memory.
func (sk *SecretKey) Wipe() {
	for i := range sk.Coeffs {
		sk.Coeffs[i] = 0
	}
	for _, r := range sk.nttRows {
		clear(r)
	}
	clear(sk.Out)
	clear(sk.rand.Master)
	clear(sk.out.Master)
}
