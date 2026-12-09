package ckks

// The client side of the protocol never calls these: they are the reference forms the tests check the served code
// against (one ciphertext at a time, the whole c0 then its subset; a plain argmax) and test hooks.

import (
	"encoding/hex"
	"sort"
)

// EncryptCoeffs is CKKS.encrypt_values after encode: fresh_seed("ct_a"), m + e (error()), c0 = NTT(m + e) - a s.
func (sk *SecretKey) EncryptCoeffs(r *Rand, m []int64, level int, scale float64) Ciphertext {
	p := sk.P
	pids := p.LevelPids(level)
	seed := r.FreshSeed("ct_a")
	e := r.Error(p.N)
	me := make([]int64, p.N)
	for i := range me {
		me[i] = m[i] + e[i]
	}
	a := p.ExpandUniform(seed, DomCtA, 0, pids)
	c0 := make([][]uint64, len(pids))
	parallel(len(pids), func(x int) {
		j := pids[x]
		t := p.tab(j)
		row := p.ToRNS(me, j)
		t.forward(row)
		s := sk.ntt(j)
		for c := range row {
			row[c] = (row[c] + t.q - t.mulB(a[x][c], s[c])) % t.q
		}
		c0[x] = row
	})
	return Ciphertext{c0, seed, level, scale}
}

// Payload is the request payload with k = subsetK (a subset upload): meta {k, layout[, scans],
// cts: [{seed, level, scale}]}, each ciphertext's c0 out of NTT form with only its coefficients j = 0 mod 2^subsetK
// (CKKS.ciphertext_to_subset), packed at its primes' widths. scans is written only for two or more scans; k and scans
// count ciphertexts (2 a window on hb-digit-v1).
func (p *Params) Payload(layout string, k int, scans []int, cts []Ciphertext, subsetK int) []byte {
	var metas []any
	var arrs [][]byte
	for _, c := range cts {
		metas = append(metas, obj("seed", hex.EncodeToString(c.Seed), "level", c.Level, "scale", c.Scale))
		arrs = append(arrs, PackRows(p.Subset(c, subsetK), p.PrimeBits(p.LevelPids(c.Level))))
	}
	return FramesDump(payloadMeta(layout, k, scans, metas), u8arrays(arrs))
}

// Subset is CKKS.ciphertext_to_subset: c0 out of NTT form, its coefficients j = 0 mod 2^k only (N / 2^k a row).
func (p *Params) Subset(c Ciphertext, k int) [][]uint64 {
	pids := p.LevelPids(c.Level)
	out := make([][]uint64, len(pids))
	parallel(len(pids), func(x int) {
		row := append([]uint64(nil), c.C0[x]...)
		p.tab(pids[x]).inverse(row)
		sub := make([]uint64, p.N>>k)
		for i := range sub {
			sub[i] = row[i<<k]
		}
		out[x] = sub
	})
	return out
}

// ChaChaBlocks is the keystream blocks at the given counters (test hook for the vectors).
func ChaChaBlocks(seed []byte, n0, n1, n2 uint32, ctrs []uint32) [][16]uint32 {
	k := keyWords(seed)
	out := make([][16]uint32, len(ctrs))
	for i, c := range ctrs {
		chachaBlock(&out[i], k, c, n0, n1, n2)
	}
	return out
}

// U8 wraps bytes as a "|u1" array.
func U8(b []byte) Array { return Array{"|u1", []int{len(b)}, b} }

// Answer is the argmax and the top-1 / top-2 gap (Client.decrypt).
func Answer(z []float64) (int, *float64) {
	o := make([]int, len(z))
	for i := range o {
		o[i] = i
	}
	sort.SliceStable(o, func(a, b int) bool { return z[o[a]] > z[o[b]] })
	if len(o) < 2 {
		return o[0], nil
	}
	g := z[o[0]] - z[o[1]]
	return o[0], &g
}

func (p *Params) INTT(row []uint64, pid int) { p.tab(pid).inverse(row) }
