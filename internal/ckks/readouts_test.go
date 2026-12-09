package ckks

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"
)

// TestReadoutVectors: every answer format, sealed in the test on dummy scores and read back: the option argmax, a
// stack read with and without its threshold, category flags (cuts, top-1 with and without a margin) and options chosen
// through an option map.
func TestReadoutVectors(t *testing.T) {
	p := liveParams(t)
	sk := Keygen(p, bytes.Repeat([]byte{3}, 32))
	cats := []string{"a", "b", "c"}
	for i, c := range []struct {
		name    string
		scores  []float64
		meta    map[string]any
		answer  int             // option answers
		flags   map[string]bool // category answers
		options []int
	}{
		{name: "option", scores: []float64{0.1, 0.9, -0.3, 0.2}, answer: 1},
		{name: "option read under th", scores: []float64{0.3, 0.2, 0.9, 0.1},
			meta: map[string]any{"read": map[string]any{"has": []int{0, 1}, "th": 0.5}}, answer: 2},
		{name: "option read over th", scores: []float64{0.7, 0.2, 0.9, 0.1},
			meta: map[string]any{"read": map[string]any{"has": []int{0, 1}, "th": 0.5}}, answer: 0},
		{name: "option read rowrel", scores: []float64{0.9, 0.4, 0.6},
			meta: map[string]any{"read": map[string]any{"has": []int{1, 2}, "rowrel": true}}, answer: 2},
		{name: "tokenpool", scores: []float64{0.4, -0.2, 0.25},
			meta:  map[string]any{"readout": "tokenpool", "cats": cats},
			flags: map[string]bool{"a": true, "b": false, "c": true}},
		{name: "linear cuts omap", scores: []float64{-0.4, -0.2, 0.25},
			meta:  map[string]any{"readout": "linear", "cats": cats, "decode": "cuts", "omap": [][]string{{"a"}, {"b", "c"}, {}}},
			flags: map[string]bool{"a": false, "b": false, "c": true}, options: []int{1}},
		{name: "linear omap none", scores: []float64{-0.4, -0.2, -0.25},
			meta:  map[string]any{"readout": "linear", "cats": cats, "omap": [][]string{{"a"}, {"b", "c"}, {}}},
			flags: map[string]bool{"a": false, "b": false, "c": false}, options: []int{2}},
		{name: "linear top1", scores: []float64{0.3, 0.5, 0.75},
			meta:  map[string]any{"readout": "linear", "cats": cats, "decode": "top1", "theta": []float64{0, 0.5, -0.5}},
			flags: map[string]bool{"a": false, "b": true, "c": false}},
		{name: "linear top1 margin", scores: []float64{0.4, 0.3, -1},
			meta:  map[string]any{"readout": "linear", "cats": cats, "decode": "top1", "theta": []float64{0, 0, 0}, "margin": 0.2},
			flags: map[string]bool{"a": true, "b": true, "c": false}},
		{name: "linear top1 below 0", scores: []float64{-0.1, -0.3, -1},
			meta:  map[string]any{"readout": "linear", "cats": cats, "decode": "top1", "theta": []float64{0, 0, 0}, "margin": 0.5},
			flags: map[string]bool{"a": false, "b": false, "c": false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, err := ParseResponse(sealed(t, p, sk, c.scores, c.meta, uint64(i+1)))
			if err != nil {
				t.Fatal(err)
			}
			if !r.Head() {
				z, err := p.OutOpen(r, sk.Out, len(c.scores))
				if err != nil {
					t.Fatal(err)
				}
				a, _ := Answer(z)
				if r.Read != nil { // a read picks on the 2-decimal scores the client reads
					rz := make([]float64, len(z))
					for i := range rz {
						rz[i] = math.Round(z[i]*100) / 100
					}
					a = r.Read.Pick(rz)
				}
				if a != c.answer {
					t.Fatalf("answer %d want %d", a, c.answer)
				}
				return
			}
			z, err := p.OutOpen(r, sk.Out, len(r.Cats))
			if err != nil {
				t.Fatal(err)
			}
			f := r.HeadFlags(z)
			if !maps.Equal(f, c.flags) {
				t.Fatalf("flags %v want %v", f, c.flags)
			}
			if got := r.OmapChosen(f); r.Omap != nil && !slices.Equal(got, c.options) {
				t.Fatalf("options %v want %v", got, c.options)
			}
		})
	}
}

// TestUnknownReadout: a readout or decode this client does not read is a plain-words error, never a guess.
func TestUnknownReadout(t *testing.T) {
	for _, meta := range []string{`{"readout":"bilinear","cats":["a"]}`, `{"readout":"linear","cats":["a"],"decode":"top3"}`} {
		_, err := ParseResponse(frameMeta(t, meta))
		var u *UnknownReadout
		if !errors.As(err, &u) {
			t.Fatalf("%s: err %v, want UnknownReadout", meta, err)
		}
		if s := err.Error(); strings.Contains(s, "update the client") || !strings.Contains(s, "nothing was decided") {
			t.Fatalf("message %q", s)
		}
	}
}

// frameMeta: a response frame with this meta JSON and two empty arrays.
func frameMeta(t *testing.T, meta string) []byte {
	t.Helper()
	head := `{"v": 1, "meta": ` + meta + `, "arrays": [{"dtype": "|u1", "shape": [0]}, {"dtype": "|u1", "shape": [0]}]}`
	out := binary.LittleEndian.AppendUint32(nil, uint32(len(head)))
	return append(out, head...)
}
