package ckks

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
)

// Readouts is every response readout this client reads. HeadReadouts answer their own categories: one score s_c per
// category, category c flagged at s_c >= 0.
var (
	Readouts     = []string{"option", "tokenpool", "linear"}
	HeadReadouts = []string{"tokenpool", "linear"}
)

// Decodes: a head readout's "decode" values this client reads: "" or "cuts" (every category at s >= 0) and "top1"
// (one label, with "theta" and "margin").
var Decodes = []string{"", "cuts", "top1"}

// UnknownReadout: the server answered in a form this client cannot read. Nothing is decided from it.
type UnknownReadout struct{ What string }

func (e *UnknownReadout) Error() string {
	return "the server answered in a format this version of the Underseal client cannot read (" + e.What + "), so " +
		"nothing was decided. Install the newest Underseal client. If you already have the newest one, the fault is " +
		"on our side: contact Underseal support"
}

// Response is a decoded response: c0 [n0] and c1 [n1] 48-bit values (three uint16 words, little end first).
type Response struct {
	Scale   float64
	Version any
	// Readout says how to read the scores: "option" (argmax over the question's options; also when the server
	// sends none), or a head readout ("tokenpool", "linear": one score per category in Cats, flagged when >= 0).
	Readout string
	Cats    []string
	Names   []string // what a person reads per category (Cats order); none: the cats
	// Omap (a head readout answering the question's own options): per option, the cats that choose
	// it (any flagged); [] chooses the option when none of the others' cats is flagged. nil: the options are the cats.
	Omap [][]string
	// Decode "top1" (with Theta per cat and Margin): one label, HeadFlags. "": every cat at s >= 0.
	Decode string
	Theta  []float64
	Margin float64
	// Read (an option readout that carries a "read"): the post-decrypt read, StackRead.
	// nil: the plain top option.
	Read   *StackRead
	C0, C1 []uint64
	Meta   json.RawMessage
}

// StackRead is a response's public "read": the answer is the top option among Has; with Th set, the first option
// not in Has when that top score is under Th. Rowrel: each option's score less the top score is part of the answer
// ("rel"), for the caller's label threshold.
type StackRead struct {
	Has    []int    `json:"has"`
	Th     *float64 `json:"th"`
	Rowrel bool     `json:"rowrel"`
}

// Pick is the option index the read answers from the scores z (the question's options, in the order sent).
func (s *StackRead) Pick(z []float64) int {
	in := make([]bool, len(z))
	c := s.Has[0]
	for _, j := range s.Has {
		in[j] = true
		if z[j] > z[c] {
			c = j
		}
	}
	if s.Th != nil && z[c] < *s.Th {
		for j := range z {
			if !in[j] {
				return j
			}
		}
	}
	return c
}

// SplitScans splits a grouped request's response (one frame, meta {"scans": n}, each scan's response bytes as one
// u8 array, in the request's order) into one response a scan. A response without
// "scans" is one scan's and comes back as is. want: the scans the request sent (a count mismatch is refused).
func SplitScans(buf []byte, want int) ([][]byte, error) {
	meta, arrs, err := FramesLoad(buf)
	if err != nil {
		return nil, err
	}
	var m struct {
		Scans *int `json:"scans"`
	}
	if err := json.Unmarshal(meta, &m); err != nil {
		return nil, err
	}
	if m.Scans == nil {
		if want != 1 {
			return nil, fmt.Errorf("response: one answer for %d scans", want)
		}
		return [][]byte{buf}, nil
	}
	if *m.Scans != want || len(arrs) != want {
		return nil, fmt.Errorf("response: %d answers (header %d) for %d scans", len(arrs), *m.Scans, want)
	}
	out := make([][]byte, want)
	for i, a := range arrs {
		if a.Dtype != "|u1" {
			return nil, fmt.Errorf("response: scan %d dtype %s", i, a.Dtype)
		}
		out[i] = a.Data
	}
	return out, nil
}

// ParseResponse reads one scan's response bytes.
func ParseResponse(buf []byte) (*Response, error) {
	meta, arrs, err := FramesLoad(buf)
	if err != nil {
		return nil, err
	}
	if len(arrs) != 2 {
		return nil, fmt.Errorf("response: %d arrays, want 2", len(arrs))
	}
	var m struct {
		Scale   float64    `json:"scale"`
		Version any        `json:"version"`
		Readout string     `json:"readout"`
		Cats    []string   `json:"cats"`
		Names   []string   `json:"names"`
		Omap    [][]string `json:"omap"`
		Decode  string     `json:"decode"`
		Theta   []float64  `json:"theta"`
		Margin  float64    `json:"margin"`
		Read    *StackRead `json:"read"`
	}
	if err := json.Unmarshal(meta, &m); err != nil {
		return nil, err
	}
	if m.Readout == "" {
		m.Readout = "option"
	}
	if !slices.Contains(Readouts, m.Readout) {
		return nil, &UnknownReadout{fmt.Sprintf("answer format %q", m.Readout)}
	}
	if slices.Contains(HeadReadouts, m.Readout) {
		if len(m.Cats) == 0 {
			return nil, fmt.Errorf("response: %s readout without cats", m.Readout)
		}
		if !slices.Contains(Decodes, m.Decode) {
			return nil, &UnknownReadout{fmt.Sprintf("decode %q", m.Decode)}
		}
		if m.Decode == "top1" && len(m.Theta) != len(m.Cats) {
			return nil, fmt.Errorf("response: top1 decode with %d cuts for %d cats", len(m.Theta), len(m.Cats))
		}
		held := map[string]bool{}
		for _, cs := range m.Omap {
			for _, c := range cs {
				if !slices.Contains(m.Cats, c) || held[c] {
					return nil, fmt.Errorf("response: option map names %q (not a category, or twice)", c)
				}
				held[c] = true
			}
		}
	} else if m.Omap != nil || m.Decode != "" {
		return nil, fmt.Errorf("response: an option readout with a category option map or decode")
	}
	if m.Read != nil && (m.Readout != "option" || len(m.Read.Has) == 0) {
		return nil, fmt.Errorf("response: a stack read on readout %q with %d options", m.Readout, len(m.Read.Has))
	}
	r := &Response{Scale: m.Scale, Version: m.Version, Readout: m.Readout, Cats: m.Cats, Names: m.Names, Meta: meta,
		Omap: m.Omap, Decode: m.Decode, Theta: m.Theta, Margin: m.Margin, Read: m.Read}
	if len(r.Names) != len(r.Cats) {
		r.Names = r.Cats
	}
	for i, a := range arrs {
		if a.Dtype != "<u2" || len(a.Shape) != 2 || a.Shape[1] != 3 || len(a.Data) != 6*a.Shape[0] {
			return nil, fmt.Errorf("response: array %d is %s %v, want <u2 [n, 3]", i, a.Dtype, a.Shape)
		}
		v := make([]uint64, a.Shape[0])
		for k := range v {
			for w := 0; w < 3; w++ {
				v[k] |= uint64(binary.LittleEndian.Uint16(a.Data[6*k+2*w:])) << (16 * w)
			}
		}
		if i == 0 {
			r.C0 = v
		} else {
			r.C1 = v
		}
	}
	return r, nil
}

// OutOpenCoeffs is the exact integer part of the response decrypt: m = (c1 s' read at c0's coefficients + c0) mod 2^48,
// centred. c1 (centred) and s' both lie in the dimension-n1 subring, so the negacyclic product is taken there
// (|c1 s'| < n1 2^47 < 2^63: exact in int64).
func (p *Params) OutOpenCoeffs(c0, c1 []uint64, sOut []int64) ([]int64, error) {
	n0, n1 := len(c0), len(c1)
	if n0 == 0 || n1 == 0 || p.N%n0 != 0 || p.N%n1 != 0 || n1%n0 != 0 {
		return nil, fmt.Errorf("response: dims n0 %d n1 %d do not divide N %d", n0, n1, p.N)
	}
	const M = uint64(1) << OutBits
	st := p.N / n1
	s := make([]int64, n1) // s' in the subring Y = X^st
	for i := 0; i < p.N; i++ {
		if sOut[i] != 0 {
			if i%st != 0 {
				return nil, fmt.Errorf("response: the secret is not in the dimension-%d subring", n1)
			}
			s[i/st] = sOut[i]
		}
	}
	c := make([]int64, n1)
	for i, v := range c1 {
		if v >= M/2 {
			c[i] = int64(v) - int64(M)
		} else {
			c[i] = int64(v)
		}
	}
	var nz []int
	for i, v := range s {
		if v != 0 {
			nz = append(nz, i)
		}
	}
	step := n1 / n0
	out := make([]int64, n0)
	for t := 0; t < n0; t++ {
		k := t * step // product coefficient k of Y^k: sum_i c[k - i] s[i] (negacyclic)
		var acc int64
		for _, i := range nz {
			j := k - i
			if j >= 0 {
				acc += c[j] * s[i]
			} else {
				acc -= c[j+n1] * s[i]
			}
		}
		m := (uint64(acc) + c0[t]) & (M - 1)
		if m >= M/2 {
			out[t] = int64(m) - int64(M)
		} else {
			out[t] = int64(m)
		}
	}
	return out, nil
}

// OutOpen decrypts and decodes a response: its first M slots (real parts), after the range check
// (OutCheck): an answer that fails it is a *RangeError, never scores.
func (p *Params) OutOpen(r *Response, sOut []int64, M int) ([]float64, error) {
	m, err := p.OutOpenCoeffs(r.C0, r.C1, sOut)
	if err != nil {
		return nil, err
	}
	full := make([]float64, p.N)
	st := p.N / len(m)
	for t, v := range m {
		full[t*st] = float64(v)
	}
	z := p.DecodeCoeffs(full, r.Scale)
	if M > len(z) {
		return nil, fmt.Errorf("M %d > slots", M)
	}
	if err := OutCheck(z, r.Scale); err != nil {
		return nil, err
	}
	out := make([]float64, M)
	for i := range out {
		out[i] = real(z[i])
	}
	return out, nil
}

// Flags: category c is flagged when its score s_c >= 0.
func Flags(cats []string, z []float64) map[string]bool {
	f := make(map[string]bool, len(cats))
	for i, c := range cats {
		f[c] = z[i] >= 0
	}
	return f
}

// Head: the response is a head readout's (its own categories in Cats).
func (r *Response) Head() bool { return slices.Contains(HeadReadouts, r.Readout) }

// HeadFlags is a head readout's flags {cat: flagged} from its decrypted scores s (Cats order): every s_c >= 0; with Decode "top1" only the argmax j of s + Theta when s_j >= 0, plus the
// runner-up when Margin > 0 and the gap in s + Theta is <= Margin (ties: the first category, a stable sort).
func (r *Response) HeadFlags(s []float64) map[string]bool {
	if r.Decode != "top1" {
		return Flags(r.Cats, s)
	}
	n := len(r.Cats)
	v := make([]float64, n)
	o := make([]int, n)
	for i := range n {
		v[i], o[i] = s[i]+r.Theta[i], i
	}
	sort.SliceStable(o, func(a, b int) bool { return v[o[a]] > v[o[b]] })
	f := make(map[string]bool, n)
	for _, c := range r.Cats {
		f[c] = false
	}
	if j := o[0]; s[j] >= 0 {
		f[r.Cats[j]] = true
		if r.Margin > 0 && n > 1 && v[j]-v[o[1]] <= r.Margin {
			f[r.Cats[o[1]]] = true
		}
	}
	return f
}

// OmapChosen is the indices of the question's options a head's flags choose through Omap: an option with cats when any of them is flagged; the [] option when none of the cats any option
// holds is flagged.
func (r *Response) OmapChosen(flags map[string]bool) []int {
	anyf := false
	for _, cs := range r.Omap {
		for _, c := range cs {
			anyf = anyf || flags[c]
		}
	}
	var out []int
	for i, cs := range r.Omap {
		hit := false
		for _, c := range cs {
			hit = hit || flags[c]
		}
		if (len(cs) > 0 && hit) || (len(cs) == 0 && !anyf) {
			out = append(out, i)
		}
	}
	return out
}

// ScansDump builds the response SplitScans reads: one scan -> its answer as is, else frames
// {"scans": n} with one u8 array an answer, in order.
func ScansDump(parts [][]byte) []byte {
	if len(parts) == 1 {
		return parts[0]
	}
	return FramesDump(obj("scans", len(parts)), u8arrays(parts))
}

// The range check: the client checks each decrypted answer before reading it. The bound is the response's own (its
// scale, public meta).
//
// The response is m mod 2^OutBits decoded at its scale, so no coefficient can hold more than
// OutLimit = 2^(OutBits-1) / scale. A slot at or past it means the answer is out of range. A result that wrapped
// decrypts to coefficients spread over the whole range: its slots land far past the bound and carry imaginary parts
// as large as their real ones, while a real answer's imaginary parts are noise (scores are real).
// Checked over all N/2 slots (the copies past M too).

// OutImagFrac: the largest |imaginary part| a slot may have, as a fraction of OutLimit (far above decryption noise;
// wrapped output reaches several times OutLimit).
const OutImagFrac = 1.0 / 16

// OutLimit is the representable bound of a response decoded at scale: 2^(OutBits-1) / scale.
func OutLimit(scale float64) float64 { return math.Ldexp(1, OutBits-1) / scale }

// RangeError: a decrypted answer outside its valid range (the request is blocked).
// It never carries the decrypted value: its low bits are noise that can leak the secret (Round2, IND-CPA-D).
type RangeError struct {
	Slot  int
	Limit float64
	Why   string // "not finite", "past the bound", "not real", "scale"
}

func (e *RangeError) Error() string {
	if e.Why == "scale" {
		return fmt.Sprintf("answer out of range: the response scale %g is not a positive finite number", e.Limit)
	}
	return fmt.Sprintf("answer out of range: slot %d %s (limit %.4g)", e.Slot, e.Why, e.Limit)
}

// OutCheck checks decoded slots z of a response at scale: scale positive and finite, every slot finite, its real part
// strictly inside (-OutLimit, OutLimit) and its imaginary part within OutImagFrac x OutLimit. -> the first failure.
func OutCheck(z []complex128, scale float64) error {
	if !(scale > 0) || math.IsInf(scale, 0) {
		return &RangeError{Slot: -1, Limit: scale, Why: "scale"}
	}
	lim := OutLimit(scale)
	for j, v := range z {
		re, im := real(v), imag(v)
		switch {
		case math.IsNaN(re) || math.IsNaN(im) || math.IsInf(re, 0) || math.IsInf(im, 0):
			return &RangeError{j, lim, "not finite"}
		case !(math.Abs(re) < lim):
			return &RangeError{j, lim, "past the bound"}
		case !(math.Abs(im) <= lim*OutImagFrac):
			return &RangeError{j, lim, "not real"}
		}
	}
	return nil
}
