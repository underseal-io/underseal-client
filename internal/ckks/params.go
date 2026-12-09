// Package ckks is the client half of Underseal's RNS-CKKS: parameters, the ChaCha20 sampling stream, the NTT,
// encoding, key generation, encryption, and the response decrypt. Its output is byte-exact with the server's
// implementation: see vectors/ and DESIGN.md.
package ckks

import (
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strconv"
	"sync"
)

const (
	maxPrime          = 1 << 31
	SpecialMarginBits = 12
	OutN              = 8192 // response secret's subring dimension
	OutDigitBits      = 16
	OutScaleBits      = 28
	OutBits           = 48
)

// Params is one legacy (one prime per level) RNS-CKKS parameter set.
type Params struct {
	Name       string
	LogN       int
	NQ         int // Q primes; top level = NQ - 1
	Dnum       int
	LogScale   int
	BasePrimes int
	NP         int // special primes (0: alpha + 1)
	Sigma      float64

	N, Slots, Alpha, K int
	Primes             []uint64 // Q (base, scaling) then P
	log2p              []float64
	KeyDigits          [][]int
	digitCap           float64
	split              [][]digitPart // per level
	special            []int         // per level
	tabs               []nttTable    // built on first use (tab): a request touches only a few primes' tables
	tabOnce            []sync.Once   // per prime
	subMu              sync.Mutex
	subTabs            map[int][]*nttTable // subset.go: per subset k, each prime's table of size N >> k (built on use)
	KeyGadget          int                 // per-key gadget bound in bits (0 = none)
	Gadgets            []Gadget            // per key top t (KeyGadget only)
}

// Gadget is one key top's per-key gadget: its digits as Q pid runs and how many special
// primes (a prefix of P) the key is made against.
type Gadget struct {
	Digits   [][]int
	NSpecial int
}

type digitPart struct {
	IDs  []int // key digit ids merged into this switching digit
	Pids []int
}

// Presets are the parameter sets a client may be asked for.
var presetDefs = map[string][5]int{ // log_n, n_q, dnum, n_p, log_scale
	"test-n10":        {10, 6, 3, 0, 30},
	"test-n12":        {12, 8, 4, 0, 30},
	"h16-g20-a31-l22": {16, 23, 6, 16, 31}, // 23 31-bit Q primes, per-key gadget
}

// presetGadget: the per-key gadget bound (bits) of a preset; absent = the legacy dnum digits.
var presetGadget = map[string]int{"h16-g20-a31-l22": 888}

// presetPrimeBits: per-level scaling-prime bit sizes. Entry i is the scaling prime of
// level BasePrimes+i; a preset without an entry has every scaling prime near 2^LogScale.
var presetPrimeBits = map[string][]int{}

var (
	presetCache = map[string]*Params{}
	presetMu    sync.Mutex
)

// Preset returns the named parameter set (tables built once).
func Preset(name string) (*Params, error) {
	presetMu.Lock()
	defer presetMu.Unlock()
	if p, ok := presetCache[name]; ok {
		return p, nil
	}
	d, ok := presetDefs[name]
	if !ok {
		return nil, fmt.Errorf("unknown preset %q", name)
	}
	p := newParams(name, d[0], d[1], d[2], d[3], d[4], presetPrimeBits[name], presetGadget[name])
	presetCache[name] = p
	return p, nil
}

func newParams(name string, logN, nq, dnum, np, logScale int, primeBits []int, gadget int) *Params {
	p := &Params{Name: name, LogN: logN, NQ: nq, Dnum: dnum, LogScale: logScale, BasePrimes: 2, NP: np, Sigma: 3.2, KeyGadget: gadget}
	p.N = 1 << logN
	p.Slots = p.N / 2
	p.Alpha = (nq + dnum - 1) / dnum
	p.K = p.Alpha + 1
	if np != 0 {
		p.K = np
	}
	base := nttPrimesBelow(p.N, maxPrime, p.BasePrimes, nil)
	ex := map[uint64]bool{}
	for _, b := range base {
		ex[b] = true
	}
	var scaling []uint64
	if primeBits == nil {
		scaling = nttPrimesNear(p.N, 1<<p.LogScale, nq-p.BasePrimes, ex)
	} else { // one nttPrimesNear pool per distinct size (descending, base excluded), drawn in primeBits order
		if len(primeBits) != nq-p.BasePrimes {
			panic(fmt.Sprintf("%s: %d prime sizes for %d scaling primes", name, len(primeBits), nq-p.BasePrimes))
		}
		cnt := map[int]int{}
		for _, b := range primeBits {
			cnt[b]++
		}
		sizes := make([]int, 0, len(cnt))
		for b := range cnt {
			sizes = append(sizes, b)
		}
		sort.Sort(sort.Reverse(sort.IntSlice(sizes)))
		pool := map[int][]uint64{}
		for _, b := range sizes {
			pool[b] = nttPrimesNear(p.N, 1<<b, cnt[b], ex)
		}
		for _, b := range primeBits {
			scaling = append(scaling, pool[b][0])
			pool[b] = pool[b][1:]
		}
	}
	for _, s := range scaling {
		ex[s] = true
	}
	special := nttPrimesBelow(p.N, maxPrime, p.K, ex)
	p.Primes = append(append(append([]uint64{}, base...), scaling...), special...)
	p.log2p = make([]float64, len(p.Primes))
	for i, q := range p.Primes {
		p.log2p[i] = math.Log2(float64(q))
	}
	for s := 0; s < nq; s += p.Alpha {
		var d []int
		for j := s; j < min(s+p.Alpha, nq); j++ {
			d = append(d, j)
		}
		p.KeyDigits = append(p.KeyDigits, d)
	}
	p.digitCap = math.Inf(-1)
	for _, d := range p.KeyDigits {
		p.digitCap = math.Max(p.digitCap, p.sumLog(d))
	}
	p.split = make([][]digitPart, nq)
	for l := 0; l < nq; l++ {
		p.split[l] = p.digitSplit(l)
	}
	p.special = make([]int, nq)
	need := 0.0
	for l := 0; l < nq; l++ {
		for _, dg := range p.split[l] {
			need = math.Max(need, p.sumLog(dg.Pids))
		}
		have, n := 0.0, p.K
		for i, j := range p.PPids() {
			have += p.log2p[j]
			if have >= need+SpecialMarginBits {
				n = i + 1
				break
			}
		}
		p.special[l] = n
	}
	if gadget != 0 {
		p.gadgets()
	}
	p.tabs = make([]nttTable, len(p.Primes))
	p.tabOnce = make([]sync.Once, len(p.Primes))
	return p
}

// tab is prime pid's NTT table, built on first use (a cold start needs only the primes a request touches).
func (p *Params) tab(pid int) *nttTable {
	p.tabOnce[pid].Do(func() {
		p.tabs[pid] = newNTTTableRoot(p.Primes[pid], primitiveRoot2N(p.Primes[pid], p.N), p.N, p.LogN)
	})
	return &p.tabs[pid]
}

// sumLog is the sum of log2(primes[j]) over pids: sequential float64 adds from 0, in pids order.
func (p *Params) sumLog(pids []int) float64 {
	s := 0.0
	for _, j := range pids {
		s += p.log2p[j]
	}
	return s
}

func (p *Params) PPids() []int { return rangeInts(p.NQ, p.NQ+p.K) }

// LevelPids are the pids of a level-l ciphertext (legacy chain: 0..l).
func (p *Params) LevelPids(l int) []int { return rangeInts(0, l+1) }

func (p *Params) digitSplit(level int) []digitPart {
	var out []digitPart
	for i, b := range p.KeyDigits {
		var d []int
		for _, j := range b {
			if j <= level {
				d = append(d, j)
			}
		}
		if len(d) == 0 {
			continue
		}
		if len(out) > 0 {
			last := &out[len(out)-1]
			merged := append(append([]int{}, last.Pids...), d...)
			if p.sumLog(merged) <= p.digitCap+1e-9 {
				last.IDs = append(last.IDs, i)
				last.Pids = merged
				continue
			}
		}
		out = append(out, digitPart{IDs: []int{i}, Pids: d})
	}
	return out
}

// KeyLive is (Q pids, key digit ids) a key cut to top serves (levels 0..top).
func (p *Params) KeyLive(top int) ([]int, []int) {
	rows := rangeInts(0, top+1)
	if p.KeyGadget != 0 { // per-key gadget: the key's own digits over Q_top, all live
		return rows, rangeInts(0, len(p.Gadgets[top].Digits))
	}
	set := map[int]bool{}
	for l := 0; l <= top; l++ {
		for _, g := range p.split[l] {
			for _, i := range g.IDs {
				set[i] = true
			}
		}
	}
	var digs []int
	for i := range set {
		digs = append(digs, i)
	}
	sort.Ints(digs)
	return rows, digs
}

// KeyDigitSpecial is how many special primes key digit i of a key cut to top is made against; 0 = dead.
func (p *Params) KeyDigitSpecial(top, i int) int {
	if p.KeyGadget != 0 { // the key's own special prefix
		return p.Gadgets[top].NSpecial
	}
	need, found := math.Inf(-1), false
	for l := 0; l <= top; l++ {
		for _, g := range p.split[l] {
			for _, id := range g.IDs {
				if id == i {
					need = math.Max(need, p.sumLog(g.Pids))
					found = true
				}
			}
		}
	}
	if !found {
		return 0
	}
	have := 0.0
	for n, j := range p.PPids() {
		have += p.log2p[j]
		if have >= need+SpecialMarginBits {
			return n + 1
		}
	}
	return p.K
}

// KeyDigitsAt is the Q pid runs of the key digits a key cut to top is made of (KeyDigits, or with a per-key gadget
// that key's own).
func (p *Params) KeyDigitsAt(top int) [][]int {
	if p.KeyGadget != 0 {
		return p.Gadgets[top].Digits
	}
	return p.KeyDigits
}

// gadgets (no small special prime): per key top t, the fewest digits d of Q_t
// (SplitByBits) whose shortest special prefix clears the largest digit by SpecialMarginBits with log Q_t + log P_t <=
// KeyGadget. KeyDigits becomes the top key's digits and Special(l) the level's extended basis P*_l (the shortest
// prefix clearing every key's digits cut to Q_l).
func (p *Params) gadgets() {
	pp := p.PPids()
	p.Gadgets = make([]Gadget, p.NQ)
	for t := 0; t < p.NQ; t++ {
		q := rangeInts(0, t+1)
		bq, lq := p.sumLog(q), make([]float64, len(q))
		for i, j := range q {
			lq[i] = p.log2p[j]
		}
		found := false
		for d := 1; d <= len(q) && !found; d++ {
			digs := SplitByBits(lq, d)
			need := math.Inf(-1)
			for _, g := range digs {
				need = math.Max(need, p.sumLog(g))
			}
			need += SpecialMarginBits
			for n := 1; n <= len(pp); n++ { // prefixes sorted by bits = by length
				if sp := p.sumLog(pp[:n]); sp >= need {
					if bq+sp <= float64(p.KeyGadget)+1e-9 {
						p.Gadgets[t], found = Gadget{digs, n}, true
					}
					break
				}
			}
		}
		if !found {
			panic(fmt.Sprintf("%s: key_gadget %d has no gadget for key top %d", p.Name, p.KeyGadget, t))
		}
	}
	p.KeyDigits = p.Gadgets[p.NQ-1].Digits
	for l := 0; l < p.NQ; l++ {
		need := math.Inf(-1)
		for t := l; t < p.NQ; t++ {
			for _, d := range p.Gadgets[t].Digits {
				var cut []int
				for _, j := range d {
					if j <= l {
						cut = append(cut, j)
					}
				}
				if len(cut) > 0 {
					need = math.Max(need, p.sumLog(cut))
				}
			}
		}
		need += SpecialMarginBits
		p.special[l] = len(pp)
		for n := 1; n <= len(pp); n++ {
			if p.sumLog(pp[:n]) >= need {
				p.special[l] = n
				break
			}
		}
	}
}

// SplitByBits: pids 0..len(bits)-1 in parts contiguous runs minimising the
// largest run's bit sum; ties: the run sums in order, lexicographically smallest. Sums rounded to 9 decimals,
// correctly rounded (via strconv).
func SplitByBits(bits []float64, parts int) [][]int {
	n := len(bits)
	pre := []float64{0}
	for _, b := range bits {
		pre = append(pre, pre[len(pre)-1]+b)
	}
	r := func(x float64) float64 { v, _ := strconv.ParseFloat(strconv.FormatFloat(x, 'f', 9, 64), 64); return v }
	type res struct {
		m    float64
		sums []float64
		cuts []int
	}
	less := func(a, b res) bool { // (max, sums) tuple order
		if a.m != b.m {
			return a.m < b.m
		}
		for i := 0; i < len(a.sums) && i < len(b.sums); i++ {
			if a.sums[i] != b.sums[i] {
				return a.sums[i] < b.sums[i]
			}
		}
		return len(a.sums) < len(b.sums)
	}
	memo := map[[2]int]res{}
	var best func(i, k int) res
	best = func(i, k int) res {
		if v, ok := memo[[2]int{i, k}]; ok {
			return v
		}
		var out res
		if k == 1 {
			s := r(pre[n] - pre[i])
			out = res{s, []float64{s}, []int{n}}
		} else {
			first := true
			for j := i + 1; j < n-k+2; j++ {
				sub := best(j, k-1)
				s := r(pre[j] - pre[i])
				c := res{math.Max(s, sub.m), append([]float64{s}, sub.sums...), append([]int{j}, sub.cuts...)}
				if first || less(c, out) {
					out, first = c, false
				}
			}
		}
		memo[[2]int{i, k}] = out
		return out
	}
	cuts := append([]int{0}, best(0, parts).cuts...)
	out := make([][]int, parts)
	for i := range out {
		out[i] = rangeInts(cuts[i], cuts[i+1])
	}
	return out
}

// GaloisElement is 5^(r mod slots) mod 2N: X -> X^g rotates the slots left by r.
func (p *Params) GaloisElement(r int) uint64 {
	r %= p.Slots
	if r < 0 {
		r += p.Slots
	}
	return powMod(5, uint64(r), uint64(2*p.N))
}

// GaloisPerm is out[k] = in[perm[k]] for X -> X^g on an NTT-form row.
func (p *Params) GaloisPerm(g uint64) []int32 {
	brv := bitReverse(p.LogN)
	perm := make([]int32, p.N)
	n2 := uint64(2 * p.N)
	for k := 0; k < p.N; k++ {
		e := uint64(2*brv[k] + 1)
		eg := e * g % n2
		perm[k] = int32(brv[(eg-1)/2])
	}
	return perm
}

func (p *Params) OutPids() []int { return []int{0, 1, p.NQ} }
func (p *Params) OutDim() int    { return min(OutN, p.N) }

// PrimeBits is the wire width of each pid's rows.
func (p *Params) PrimeBits(pids []int) []int {
	out := make([]int, len(pids))
	for i, j := range pids {
		out[i] = bits.Len64(p.Primes[j])
	}
	return out
}

func rangeInts(a, b int) []int {
	out := make([]int, 0, b-a)
	for i := a; i < b; i++ {
		out = append(out, i)
	}
	return out
}

func powMod(b, e, m uint64) uint64 {
	r := uint64(1) % m
	b %= m
	for e > 0 {
		if e&1 == 1 {
			r = mulMod(r, b, m)
		}
		b = mulMod(b, b, m)
		e >>= 1
	}
	return r
}

func mulMod(a, b, m uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	_, r := bits.Div64(hi%m, lo, m)
	return r
}

func isPrime(n uint64) bool {
	if n < 2 {
		return false
	}
	small := []uint64{2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41}
	for _, q := range small {
		if n%q == 0 {
			return n == q
		}
	}
	d, s := n-1, 0
	for d%2 == 0 {
		d /= 2
		s++
	}
outer:
	for _, a := range small {
		x := powMod(a, d, n)
		if x == 1 || x == n-1 {
			continue
		}
		for r := 0; r < s-1; r++ {
			x = mulMod(x, x, n)
			if x == n-1 {
				continue outer
			}
		}
		return false
	}
	return true
}

func nttPrimesBelow(n int, start uint64, count int, ex map[uint64]bool) []uint64 {
	m := uint64(2 * n)
	c := (start-1)/m*m + 1
	if c >= start {
		c -= m
	}
	var out []uint64
	for len(out) < count {
		if c <= m {
			panic("ran out of NTT primes")
		}
		if !ex[c] && isPrime(c) {
			out = append(out, c)
		}
		c -= m
	}
	return out
}

func nttPrimesNear(n int, target uint64, count int, ex map[uint64]bool) []uint64 {
	m := int64(2 * n)
	type walker struct{ c, step int64 }
	next := func(w *walker) (uint64, bool) {
		for m < w.c && w.c < maxPrime {
			c := uint64(w.c)
			w.c += w.step
			if !ex[c] && isPrime(c) {
				return c, true
			}
		}
		return 0, false
	}
	t := int64(target)
	below := (t/m)*m + 1
	if below >= maxPrime { // target 2^31 (31-bit scaling primes): start below the cap
		below = (maxPrime-1)/m*m + 1
	}
	sides := []*walker{{(t/m+1)*m + 1, m}, {below, -m}}
	var out []uint64
	for len(out) < count {
		if len(sides) == 0 {
			panic("ran out of NTT primes")
		}
		i := len(out) % len(sides)
		if c, ok := next(sides[i]); ok {
			out = append(out, c)
		} else {
			sides = append(sides[:i], sides[i+1:]...)
		}
	}
	return out
}

func primitiveRoot2N(q uint64, n int) uint64 {
	for g := uint64(2); g < q; g++ {
		if powMod(g, (q-1)/2, q) == 1 {
			continue
		}
		r := powMod(g, (q-1)/uint64(2*n), q)
		if powMod(r, uint64(n), q) == q-1 {
			return r
		}
	}
	panic("no 2n-th root")
}

func bitReverse(nbits int) []int {
	out := make([]int, 1<<nbits)
	for i := range out {
		out[i] = int(bits.Reverse64(uint64(i)) >> (64 - nbits))
	}
	return out
}
