package ckks

import "testing"

func seedFrames(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 0, '{'})
	f.Add(FramesDump(obj("x", 1), []Array{U8([]byte{1, 2, 3})}))
	if p, err := Preset("test-n10"); err == nil { // a small sealed response
		sk := Keygen(p, make([]byte, 32))
		if b, err := p.SealScores(sk.Out, []float64{1, -1}, 1<<30, 64, p.N, nil, 1); err == nil {
			f.Add(b)
		}
	}
	// a short dtype and a negative / overflowing shape (inputs that used to crash)
	f.Add(framesRaw(`{"v": 1, "meta": {}, "arrays": [{"dtype": "u", "shape": [1]}]}`))
	f.Add(framesRaw(`{"v": 1, "meta": {}, "arrays": [{"dtype": "<u2", "shape": [-4, 3]}]}`))
	f.Add(framesRaw(`{"v": 1, "meta": {}, "arrays": [{"dtype": "<u8", "shape": [4611686018427387904, 4]}]}`))
}

func framesRaw(head string) []byte {
	b := []byte{byte(len(head)), byte(len(head) >> 8), 0, 0}
	return append(append(b, head...), make([]byte, 16)...)
}

// FuzzFramesLoad: no input panics; every array returned lies inside the message.
func FuzzFramesLoad(f *testing.F) {
	seedFrames(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, arrs, err := FramesLoad(b)
		if err != nil {
			return
		}
		total := 0
		for _, a := range arrs {
			total += len(a.Data)
		}
		if total > len(b) {
			t.Fatalf("arrays hold %d bytes of a %d-byte message", total, len(b))
		}
	})
}

// FuzzParseResponse: a malformed server response is an error, never a panic, through the open.
func FuzzParseResponse(f *testing.F) {
	seedFrames(f)
	p, err := Preset("test-n10")
	if err != nil {
		f.Fatal(err)
	}
	sOut := make([]int64, p.N)
	sOut[0], sOut[p.N/2] = 1, -1
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseResponse(b)
		if err != nil {
			return
		}
		p.OutOpen(r, sOut, 2)
	})
}

// TestFramesLoadRejects: the inputs that used to panic are errors.
func TestFramesLoadRejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		head string
	}{
		{"short dtype", `{"v": 1, "meta": {}, "arrays": [{"dtype": "u", "shape": [1]}]}`},
		{"empty dtype", `{"v": 1, "meta": {}, "arrays": [{"dtype": "", "shape": [1]}]}`},
		{"bad dtype size", `{"v": 1, "meta": {}, "arrays": [{"dtype": "<u0", "shape": [1]}]}`},
		{"negative shape", `{"v": 1, "meta": {}, "arrays": [{"dtype": "<u2", "shape": [-4, 3]}]}`},
		{"overflowing shape", `{"v": 1, "meta": {}, "arrays": [{"dtype": "<u8", "shape": [4611686018427387904, 4]}]}`},
		{"past the end", `{"v": 1, "meta": {}, "arrays": [{"dtype": "|u1", "shape": [17]}]}`},
		{"version", `{"v": 2, "meta": {}, "arrays": []}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := FramesLoad(framesRaw(tc.head)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, _, err := FramesLoad(framesRaw(`{"v": 1, "meta": {}, "arrays": [{"dtype": "|u1", "shape": [16]}]}`)); err != nil {
		t.Fatal(err)
	}
}
