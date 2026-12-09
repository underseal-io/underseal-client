package ckks

import (
	"fmt"
	"math"
	"math/cmplx"
	"sync"
)

// Canonical embedding: slot j is m evaluated at zeta^(5^j mod 2N), zeta = exp(i pi / N).
// encode: ev[k_j] = z_j, ev[kc_j] = conj z_j, b = fft(ev) / N, m_i = rint(Re(b_i conj(zeta^i)) * scale).
// Float64: a port may differ by +-1 on rare rounding ties (the vectors measure the rate).

type fftTables struct {
	k, kc []int
	zeta  []complex128
	w     []complex128 // exp(-2 pi i j / N), j < N/2
	brv   []int
}

var (
	fftCache = map[int]*fftTables{}
	fftMu    sync.Mutex
)

func (p *Params) fft() *fftTables {
	fftMu.Lock()
	defer fftMu.Unlock()
	if t, ok := fftCache[p.N]; ok {
		return t
	}
	n := p.N
	t := &fftTables{k: make([]int, n/2), kc: make([]int, n/2), zeta: make([]complex128, n), w: make([]complex128, n/2)}
	acc := 1
	for j := 0; j < n/2; j++ {
		t.k[j] = (acc - 1) / 2
		t.kc[j] = (2*n - acc - 1) / 2
		acc = acc * 5 % (2 * n)
	}
	for i := 0; i < n; i++ {
		t.zeta[i] = cmplx.Exp(complex(0, math.Pi*float64(i)/float64(n)))
	}
	for j := 0; j < n/2; j++ {
		s, c := math.Sincos(-2 * math.Pi * float64(j) / float64(n))
		t.w[j] = complex(c, s)
	}
	t.brv = bitReverse(p.LogN)
	fftCache[n] = t
	return t
}

// dft is the in-place radix-2 DFT, sign -1 (forward) or +1 (unnormalised inverse).
// (norace: see chachaBlock)
//
//go:norace
func (t *fftTables) dft(a []complex128, inverse bool) {
	n := len(a)
	for i, j := range t.brv {
		if i < j {
			a[i], a[j] = a[j], a[i]
		}
	}
	for size := 2; size <= n; size <<= 1 {
		half, stride := size/2, n/size
		for s := 0; s < n; s += size {
			for k := 0; k < half; k++ {
				w := t.w[k*stride]
				if inverse {
					w = cmplx.Conj(w)
				}
				u, v := a[s+k], a[s+k+half]*w
				a[s+k], a[s+k+half] = u+v, u-v
			}
		}
	}
}

// EncodeCoeffs: slot values (<= N/2, zero padded) -> rounded coefficients of scale * m(X).
func (p *Params) EncodeCoeffs(values []complex128, scale float64) ([]int64, error) {
	if len(values) > p.Slots {
		return nil, fmt.Errorf("%d values > %d slots", len(values), p.Slots)
	}
	t := p.fft()
	ev := make([]complex128, p.N)
	for j, z := range values {
		ev[t.k[j]] = z
		ev[t.kc[j]] = cmplx.Conj(z)
	}
	t.dft(ev, false)
	out := make([]int64, p.N)
	nf := float64(p.N)
	for i, b := range ev {
		b /= complex(nf, 0)
		m := real(b*cmplx.Conj(t.zeta[i])) * scale
		if math.Abs(m) >= 1<<62 {
			return nil, fmt.Errorf("encoded coefficients exceed 2^62")
		}
		out[i] = int64(math.RoundToEven(m))
	}
	return out, nil
}

// DecodeCoeffs: coefficients of scale * m(X) -> the N/2 slot values.
func (p *Params) DecodeCoeffs(c []float64, scale float64) []complex128 {
	t := p.fft()
	b := make([]complex128, p.N)
	for i, v := range c {
		b[i] = complex(v, 0) * t.zeta[i]
	}
	t.dft(b, true) // ifft * N = the unnormalised inverse
	out := make([]complex128, p.Slots)
	for j, k := range t.k {
		out[j] = b[k] / complex(scale, 0)
	}
	return out
}
