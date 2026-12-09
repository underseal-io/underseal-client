package ckks

import "math/bits"

// Negacyclic NTT mod one prime q < 2^31: psi[k] = r^brv(k), r a primitive 2N-th root
// (the smallest non-residue generator's power), Cooley-Tukey forward / Gentleman-Sande inverse, bit-reversed order.
type nttTable struct {
	q, ninv, ninvS uint64
	psi, psiS      []uint64 // Shoup companions: floor(w * 2^32 / q)
	ipsi, ipsiS    []uint64
	bar            uint64 // floor(2^64 / q) for Barrett reduction of 62-bit products
}

func shoup(w, q uint64) uint64 { return (w << 32) / q }

// newNTTTableRoot is the table for the primitive 2n-th root r (a folded subset transform uses r^(2^k) of the full
// table's root: subset.go).
func newNTTTableRoot(q, r uint64, n, logN int) nttTable {
	ri := powMod(r, q-2, q)
	hi, _ := bits.Div64(1, 0, q) // floor(2^64 / q)
	t := nttTable{q: q, bar: hi, psi: make([]uint64, n), psiS: make([]uint64, n), ipsi: make([]uint64, n), ipsiS: make([]uint64, n)}
	pw, ipw := make([]uint64, n), make([]uint64, n) // r^j, r^-j by successive products (exact, Barrett)
	pw[0], ipw[0] = 1, 1
	for j := 1; j < n; j++ {
		pw[j], ipw[j] = t.mulB(pw[j-1], r), t.mulB(ipw[j-1], ri)
	}
	for k := 0; k < n; k++ {
		b := int(bits.Reverse64(uint64(k)) >> (64 - logN))
		t.psi[k], t.ipsi[k] = pw[b], ipw[b]
		t.psiS[k] = shoup(t.psi[k], q)
		t.ipsiS[k] = shoup(t.ipsi[k], q)
	}
	t.ninv = powMod(uint64(n), q-2, q)
	t.ninvS = shoup(t.ninv, q)
	return t
}

// mulS is a*w mod q for a < 2^32 and a precomputed Shoup ws.
func mulS(a, w, ws, q uint64) uint64 {
	t := (a * ws) >> 32
	r := a*w - t*q
	if r >= q {
		r -= q
	}
	return r
}

// mulB is a*b mod q for a, b < q < 2^31 (Barrett).
func (t *nttTable) mulB(a, b uint64) uint64 {
	x := a * b
	h, _ := bits.Mul64(x, t.bar)
	r := x - h*t.q
	for r >= t.q {
		r -= t.q
	}
	return r
}

// (norace: see chachaBlock)
//
//go:norace
func (t *nttTable) forward(a []uint64) {
	n, q := len(a), t.q
	for m, h := 1, n/2; m < n; m, h = m*2, h/2 {
		for i := 0; i < m; i++ {
			w, ws := t.psi[m+i], t.psiS[m+i]
			j0 := i * 2 * h
			for j := j0; j < j0+h; j++ {
				u, v := a[j], mulS(a[j+h], w, ws, q)
				s := u + v
				if s >= q {
					s -= q
				}
				a[j] = s
				a[j+h] = u + q - v
				if a[j+h] >= q {
					a[j+h] -= q
				}
			}
		}
	}
}

// (norace: see chachaBlock)
//
//go:norace
func (t *nttTable) inverse(a []uint64) {
	n, q := len(a), t.q
	for step, h := 1, n/2; h >= 1; step, h = step*2, h/2 {
		for i := 0; i < h; i++ {
			w, ws := t.ipsi[h+i], t.ipsiS[h+i]
			j0 := i * 2 * step
			for j := j0; j < j0+step; j++ {
				u, v := a[j], a[j+step]
				s := u + v
				if s >= q {
					s -= q
				}
				a[j] = s
				a[j+step] = mulS(u+q-v, w, ws, q)
			}
		}
	}
	for j := range a {
		a[j] = mulS(a[j], t.ninv, t.ninvS, q)
	}
}

// NTT transforms row in place (row is mod Primes[pid]).
func (p *Params) NTT(row []uint64, pid int) { p.tab(pid).forward(row) }

// ToRNS is the signed coefficients mod Primes[pid].
func (p *Params) ToRNS(c []int64, pid int) []uint64 {
	q := int64(p.Primes[pid])
	out := make([]uint64, len(c))
	for i, v := range c {
		v %= q
		if v < 0 {
			v += q
		}
		out[i] = uint64(v)
	}
	return out
}

// nttOf is NTT(to_rns(c)) over each pid.
func (p *Params) nttOf(c []int64, pids []int) [][]uint64 {
	out := make([][]uint64, len(pids))
	parallel(len(pids), func(r int) {
		row := p.ToRNS(c, pids[r])
		p.NTT(row, pids[r])
		out[r] = row
	})
	return out
}
