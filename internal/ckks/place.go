package ckks

import (
	"fmt"
	"math"
)

// The windows of the payload. The client sends the text's raw bytes only. TraceLayout names the hb-trace-v1 layout
// for the request checks (check.go).
const (
	WinBytes    = 256 // bytes a window: one window a ciphertext
	BytesPerPos = 4   // bytes a group in the hb-trace-v1 placement
	HbPerWin    = 2 * BytesPerPos
	TraceLayout = "hb-trace-v1"
)

// Windows: the windows n text bytes take (at least one).
func Windows(n int) int { return max(1, (n+WinBytes-1)/WinBytes) }

// TraceWindows splits each text's UTF-8 bytes exactly as given into its own 256-byte windows (at least one; the last
// zero-padded by the placement), the texts back to back. -> each text's window count (the payload meta "scans"; sum = k) and the windows.
func TraceWindows(texts [][]byte) (scans []int, wins [][]byte, err error) {
	if len(texts) == 0 {
		return nil, nil, fmt.Errorf("trace layout: no text")
	}
	for _, t := range texts {
		n := Windows(len(t))
		scans = append(scans, n)
		for i := 0; i < n; i++ {
			wins = append(wins, t[min(i*WinBytes, len(t)):min((i+1)*WinBytes, len(t))])
		}
	}
	return scans, wins, nil
}

// The "hb-digit-v1" payload layout. Each half byte (nibble) is sent as two base-4 digits, A = nib >> 2 and B =
// nib & 3, each as one of 4 public numbers (DigitNodes), in two ciphertexts a window (A first, then B) at a shifted
// placement (DigitSlot). The wire's k and scans count ciphertexts (2 a window); no subset_k is written.
const (
	DigitLayout = "hb-digit-v1"
	DigitPer    = 512 // a window's period (2 x 256 half bytes)
	DigitC0     = 39  // block j holds half byte (j - C0) mod 512
)

// DigitNodes: -cos(pi (2 i + 1) / 8) in the order [2, 1, 0, 3] (exact float64).
var DigitNodes = [4]float64{0x1.87de2a6aea962p-2, -0x1.87de2a6aea964p-2, -0x1.d906bcf328d46p-1, 0x1.d906bcf328d46p-1}

// digitRep: R = slots / 512 period copies a slot block, Q = 512 / R, and the block size B.
func digitRep(slots int) (r, q, b int, err error) {
	r = slots / DigitPer
	if r < 1 || r*DigitPer != slots || DigitPer%r != 0 {
		return 0, 0, 0, fmt.Errorf("digit layout: %d slots", slots)
	}
	b = 16
	if r != 64 {
		b = max(2, int(math.Ceil(math.Sqrt(float64(2*r-1)))))
	}
	return r, DigitPer / r, b, nil
}

// DigitSlot: the period slot of half byte hb (= 2 byte + h, h 0 the high nibble).
func DigitSlot(hb, slots int) (int, error) {
	r, q, b, err := digitRep(slots)
	if err != nil {
		return 0, err
	}
	beta := (hb + DigitC0) % DigitPer
	u, v := beta/q, beta%q
	return ((r*v+u+(r-1)-(b-1))%DigitPer + DigitPer) % DigitPer, nil
}

// DigitPlace: one window (at most WinBytes bytes, zero-padded) as its two slot vectors (A, B):
// half byte hb's digits at period slot DigitSlot(hb), value DigitNodes[digit]; the 512-slot period repeated 2^k times
// (slots >> k must be 512).
func DigitPlace(win []byte, slots, k int) (a, b []float64, err error) {
	if len(win) > WinBytes || k < 0 || slots>>k != DigitPer {
		return nil, nil, fmt.Errorf("digit layout: %d bytes, %d slots, trace_k %d (one window of %d bytes, period %d)", len(win), slots, k, WinBytes, DigitPer)
	}
	a, b = make([]float64, slots), make([]float64, slots)
	seen := make([]bool, DigitPer)
	for hb := 0; hb < 2*WinBytes; hb++ {
		by := byte(0)
		if hb/2 < len(win) {
			by = win[hb/2]
		}
		nib := by >> 4
		if hb%2 == 1 {
			nib = by & 15
		}
		t, err := DigitSlot(hb, slots)
		if err != nil {
			return nil, nil, err
		}
		if seen[t] {
			return nil, nil, fmt.Errorf("digit layout: slot %d placed twice at %d slots", t, slots)
		}
		seen[t] = true
		a[t], b[t] = DigitNodes[nib>>2], DigitNodes[nib&3]
	}
	for c := 1; c < 1<<k; c++ {
		copy(a[c*DigitPer:(c+1)*DigitPer], a[:DigitPer])
		copy(b[c*DigitPer:(c+1)*DigitPer], b[:DigitPer])
	}
	return a, b, nil
}

// DigitUnplace inverts DigitPlace on one copy-consistent pair: the window's bytes back (nearest digit node at
// every copy; an error when the copies disagree) and the largest distance to a node.
func DigitUnplace(a, b []float64, slots, k int) ([]byte, float64, error) {
	if len(a) != slots || len(b) != slots || slots>>k != DigitPer {
		return nil, 0, fmt.Errorf("digit layout: %d and %d values, %d slots, trace_k %d", len(a), len(b), slots, k)
	}
	near := func(x float64) (int, float64) {
		best, d := 0, math.Inf(1)
		for i, n := range DigitNodes {
			if e := math.Abs(x - n); e < d {
				best, d = i, e
			}
		}
		return best, d
	}
	out, worst := make([]byte, WinBytes), 0.0
	for hb := 0; hb < 2*WinBytes; hb++ {
		t, err := DigitSlot(hb, slots)
		if err != nil {
			return nil, 0, err
		}
		var nib byte
		for c := 0; c < 1<<k; c++ {
			da, ea := near(a[c*DigitPer+t])
			db, eb := near(b[c*DigitPer+t])
			worst = max(worst, ea, eb)
			n := byte(da<<2 | db)
			if c == 0 {
				nib = n
			} else if n != nib {
				return nil, worst, fmt.Errorf("digit layout: the copies disagree at half byte %d", hb)
			}
		}
		if hb%2 == 0 {
			out[hb/2] = nib << 4
		} else {
			out[hb/2] |= nib
		}
	}
	return out, worst, nil
}
