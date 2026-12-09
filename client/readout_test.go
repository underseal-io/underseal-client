package client

import (
	"testing"

	"underseal.dev/client/internal/ckks"
)

// TestLinearHeadAnswers: a linear head answers a yes/no question through its option map: yes = any
// category flagged, no = none; the categories carry the flags; a top-1 decode flags one label and the answer stays on
// its side of 0.5. (The decrypt of each readout: TestReadoutVectors in internal/ckks.)
func TestLinearHeadAnswers(t *testing.T) {
	cats := []string{"pii", "financial", "health"}
	noul := question{typ: TypeNoul, options: []string{"yes", "no"}}
	choice := question{typ: TypeChoice, options: []string{"has card data", "clean"}}
	cases := []struct {
		name   string
		resp   ckks.Response
		q      question
		z      []float64
		yes    bool
		choice string
		flag   []string
	}{
		{"noul omap yes", ckks.Response{Readout: "linear", Cats: cats, Omap: [][]string{cats, {}}}, noul,
			[]float64{2.1, 3.4, -4}, true, "", []string{"financial", "pii"}},
		{"noul omap no", ckks.Response{Readout: "linear", Cats: cats, Omap: [][]string{cats, {}}}, noul,
			[]float64{-2.1, -3.4, -4}, false, "", nil},
		{"noul no omap", ckks.Response{Readout: "linear", Cats: cats}, noul, []float64{-2.1, 0.7, -4}, true, "", []string{"financial"}},
		{"top1 argmax under its cut", ckks.Response{Readout: "linear", Cats: cats, Decode: "top1", Theta: []float64{5, 0, 0}},
			noul, []float64{-0.5, 0.3, -4}, false, "", nil},
		{"choice omap", ckks.Response{Readout: "linear", Cats: cats, Omap: [][]string{{"financial"}, {}}}, choice,
			[]float64{2, -1, -4}, false, "clean", []string{"pii"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := categoryAnswer(c.q, &c.resp, c.z)
			var on []string
			for _, k := range []string{"financial", "health", "pii"} {
				if a.Categories[k].Flagged {
					on = append(on, k)
				}
			}
			if len(on) != len(c.flag) || (len(on) > 0 && on[0] != c.flag[0]) {
				t.Fatalf("flags %v want %v", on, c.flag)
			}
			if c.q.typ == TypeNoul {
				if a.Noul == nil || (*a.Noul >= 0.5) != c.yes {
					t.Fatalf("noul %v want yes=%v (%+v)", a.Noul, c.yes, a)
				}
				return
			}
			if a.Choice != c.choice || a.Confidence == nil || *a.Confidence < 0.5 {
				t.Fatalf("choice %q conf %v want %q", a.Choice, a.Confidence, c.choice)
			}
		})
	}
}

// TestStackAnswer: a stack list's read: under a 0.30 threshold the out-of-scope option (the one
// without texts) is the choice; over it the top option with texts; rowrel adds each option's score less the
// top one. Probabilities stay the softmax of the scores. (The pick: TestReadoutVectors.)
func TestStackAnswer(t *testing.T) {
	q := question{typ: TypeChoice, options: []string{"balance", "oos", "transfer"}}
	th := 0.30
	oos := &ckks.StackRead{Has: []int{0, 2}, Th: &th}
	z := []float64{0.21, 3.0, -1.0}
	a := stackAnswer(q, oos, z, optionAnswer(q, z))
	if a.Choice != "oos" || *a.Confidence != a.Probabilities["oos"] || a.Relative != nil {
		t.Fatalf("under the threshold: %+v", a)
	}
	z = []float64{0.31, 3.0, -1.0}
	if a = stackAnswer(q, oos, z, optionAnswer(q, z)); a.Choice != "balance" || *a.Confidence != a.Probabilities["balance"] {
		t.Fatalf("over the threshold: %+v", a)
	}
	multi := &ckks.StackRead{Has: []int{0, 1, 2}, Rowrel: true}
	z = []float64{1.004, 2.5, -1.0}
	a = stackAnswer(q, multi, z, optionAnswer(q, z))
	if a.Choice != "oos" || a.Relative["oos"] != 0 || a.Relative["balance"] != -1.5 || a.Relative["transfer"] != -3.5 {
		t.Fatalf("rowrel: %+v", a)
	}
}
