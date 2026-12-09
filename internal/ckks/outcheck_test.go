package ckks

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

// TestOutCheckVectors: responses sealed on dummy scores (option, category, near the largest score a response carries)
// pass the range check with room: their slots' largest |real| and |imaginary| parts, as fractions of OutLimit, are logged.
func TestOutCheckVectors(t *testing.T) {
	p := liveParams(t)
	sk := Keygen(p, bytes.Repeat([]byte{5}, 32))
	bufs := map[string][]byte{
		"option":   sealed(t, p, sk, []float64{-1.25, 2.5, 0.75}, nil, 1),
		"category": sealed(t, p, sk, []float64{0.5, -0.5}, map[string]any{"readout": "tokenpool", "cats": []string{"a", "b"}}, 2),
		"large":    sealed(t, p, sk, []float64{OutLimit(1<<36) / 2, -OutLimit(1<<36) / 2}, nil, 3),
	}
	for k, b := range bufs {
		r, err := ParseResponse(b)
		if err != nil {
			t.Fatal(err)
		}
		z := decodeAll(t, p, r, sk.Out)
		lim := OutLimit(r.Scale)
		var re, im float64
		for _, v := range z {
			re, im = max(re, math.Abs(real(v))), max(im, math.Abs(imag(v)))
		}
		t.Logf("%s: scale %.4g limit %.4g; max |re| %.3g of it, max |im| %.3g of it", k, r.Scale, lim, re/lim, im/lim)
		if err := OutCheck(z, r.Scale); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if im/lim > OutImagFrac/100 {
			t.Fatalf("%s: imaginary noise %.3g of the limit, too close to OutImagFrac", k, im/lim)
		}
	}
}

func decodeAll(t *testing.T, p *Params, r *Response, sOut []int64) []complex128 {
	t.Helper()
	m, err := p.OutOpenCoeffs(r.C0, r.C1, sOut)
	if err != nil {
		t.Fatal(err)
	}
	full := make([]float64, p.N)
	for i, v := range m {
		full[i*(p.N/len(m))] = float64(v)
	}
	return p.DecodeCoeffs(full, r.Scale)
}

// TestOutCheck: in range passes; just past the bound (either sign), NaN, Inf, an imaginary part past its tolerance and a
// bad scale each fail with a *RangeError.
func TestOutCheck(t *testing.T) {
	const scale = 1 << 43 // limit 2^47 / 2^43 = 16
	lim := OutLimit(scale)
	if lim != 16 {
		t.Fatalf("limit %g", lim)
	}
	ok := []complex128{0, 1.5, -3.25, complex(math.Nextafter(lim, 0), 0), complex(-math.Nextafter(lim, 0), lim*OutImagFrac)}
	if err := OutCheck(ok, scale); err != nil {
		t.Fatalf("in range: %v", err)
	}
	for _, c := range []struct {
		name string
		v    complex128
		why  string
	}{
		{"at the limit", complex(lim, 0), "past the bound"},
		{"just over", complex(math.Nextafter(lim, math.Inf(1)), 0), "past the bound"},
		{"negative over", complex(-lim*1.001, 0), "past the bound"},
		{"far over", complex(7.9e132, 0), "past the bound"},
		{"NaN", complex(math.NaN(), 0), "not finite"},
		{"NaN imaginary", complex(0, math.NaN()), "not finite"},
		{"+Inf", complex(math.Inf(1), 0), "not finite"},
		{"-Inf", complex(math.Inf(-1), 0), "not finite"},
		{"not real", complex(1, lim*OutImagFrac*1.01), "not real"},
	} {
		z := append(append([]complex128{}, ok...), c.v)
		var re *RangeError
		if err := OutCheck(z, scale); !errors.As(err, &re) || re.Why != c.why || re.Slot != len(ok) {
			t.Errorf("%s: %v, want %q at slot %d", c.name, err, c.why, len(ok))
		}
	}
	for _, s := range []float64{0, -1, math.Inf(1), math.NaN()} {
		var re *RangeError
		if err := OutCheck(ok, s); !errors.As(err, &re) || re.Why != "scale" {
			t.Errorf("scale %g: %v", s, err)
		}
	}
}
