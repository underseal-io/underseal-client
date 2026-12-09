package client

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"underseal.dev/client/internal/ckks"
)

// The range check: a decrypted answer outside its valid range blocks the whole request.

// skew returns response bytes whose decrypted score `ch` (and its copies: every slot j with j mod P = ch, P = n0 / 2,
// the response's period) moves by add, by adding the encoded shift to c0 (m = c1 s' + c0, so the shift is exact).
// limit: the response's OutLimit.
func skew(t *testing.T, resp []byte, ch int, add float64) (out []byte, limit float64) {
	t.Helper()
	r, err := ckks.ParseResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ckks.Preset("h16-g20-a31-l22")
	if err != nil {
		t.Fatal(err)
	}
	n0 := len(r.C0)
	v := make([]complex128, p.Slots)
	for j := ch; j < len(v); j += n0 / 2 {
		v[j] = complex(add, 0)
	}
	co, err := p.EncodeCoeffs(v, r.Scale)
	if err != nil {
		t.Fatal(err)
	}
	st := p.N / n0
	for i, c := range co {
		if i%st != 0 && (c > 1 || c < -1) {
			t.Fatalf("shift leaves the subring: coefficient %d is %d", i, c)
		}
	}
	out = append([]byte{}, resp...)
	off := 4 + int(binary.LittleEndian.Uint32(out)) // c0 is the first array after the header
	for k := 0; k < n0; k++ {
		x := (r.C0[k] + uint64(co[k*st])) & (1<<ckks.OutBits - 1)
		for w := range 3 {
			binary.LittleEndian.PutUint16(out[off+6*k+2*w:], uint16(x>>(16*w)))
		}
	}
	return out, ckks.OutLimit(r.Scale)
}

// garbage: resp with c0 replaced by uniform 48-bit values (what a result that wrapped inside the circuit decrypts to).
func garbage(resp []byte, seed uint64) []byte {
	r, _ := ckks.ParseResponse(resp)
	out := append([]byte{}, resp...)
	off := 4 + int(binary.LittleEndian.Uint32(out))
	g := rand.New(rand.NewPCG(seed, 1))
	for k := range r.C0 {
		x := g.Uint64() & (1<<ckks.OutBits - 1)
		for w := range 3 {
			binary.LittleEndian.PutUint16(out[off+6*k+2*w:], uint16(x>>(16*w)))
		}
	}
	return out
}

func isRange(err error) bool {
	var re *ckks.RangeError
	return errors.As(err, &re)
}

// TestRangeCheck: an option answer in range is read; one past the bound (either sign, just over or far), or one that
// wrapped inside the circuit (uniform coefficients), is an error wrapping *ckks.RangeError and no result.
func TestRangeCheck(t *testing.T) {
	s, c := ready(t)
	opt := s.response // setup's option answer
	ask := map[string]Question{"w": {Type: TypeChoice, Instructions: "Which?", Criteria: map[string]string{"a": "", "b": ""}}}
	_, lim := skew(t, opt, 0, 0)
	if _, _, err := c.Decide(context.Background(), "", txt("hello"), ask); err != nil {
		t.Fatal(err)
	}
	sk, _, _, err := c.loadKey()
	if err != nil {
		t.Fatal(err)
	}
	r0, _ := ckks.ParseResponse(opt)
	z, err := sk.P.OutOpen(r0, sk.Out, 2)
	if err != nil {
		t.Fatal(err)
	}
	x := z[0] // option a's decrypted score
	for _, tc := range []struct {
		name string
		to   float64 // option a's score after the shift
		ok   bool
	}{
		{"in range", 0.5 * lim, true},
		{"just under", -lim * (1 - 1e-6), true},
		{"just over", lim * (1 + 1e-6), false},
		{"negative over", -lim * (1 + 1e-6), false},
		{"far over", 3 * lim, false},
	} {
		s.response, _ = skew(t, opt, 0, tc.to-x)
		res, _, err := c.Decide(context.Background(), "", txt("hello"), ask)
		switch {
		case tc.ok && (err != nil || res.Answers["w"].Error != ""):
			t.Errorf("%s: %v", tc.name, err)
		case !tc.ok && (!isRange(err) || res == nil || res.Answers["w"].Choice != "" || !strings.Contains(res.Answers["w"].Error, "past the bound") ||
			!strings.Contains(err.Error(), "past the bound")):
			t.Errorf("%s: %v, %v; want past the bound", tc.name, res, err)
		}
	}
	for seed := range uint64(20) {
		s.response = garbage(opt, seed)
		_, _, err := c.Decide(context.Background(), "", txt("hello"), ask)
		if !isRange(err) {
			t.Fatalf("wrapped answer %d read: %v", seed, err)
		}
		if seed == 0 {
			t.Log(err)
		}
	}
}

// TestRangeCheckGrouped: three texts in one request, the second's answer past the bound: the call fails with a range
// error (one request sent), every decision rides along, the bad one's answer is {"error"} and the others are read.
func TestRangeCheckGrouped(t *testing.T) {
	s, c := ready(t)
	_, lim := skew(t, s.response, 1, 0)
	bad, _ := skew(t, s.response, 1, 2*lim)
	s.responses = [][]byte{s.response, bad, s.response}
	n := len(s.reqIDs)
	rs, _, err := c.DecideMany(context.Background(), "", []any{txt("one"), txt("two"), txt("three")}, hookQuestions)
	if !isRange(err) || !strings.Contains(err.Error(), "state 2 of 3") {
		t.Fatalf("err %v", err)
	}
	q := HookQuestionName
	if len(s.reqIDs) != n+1 || len(rs) != 3 || rs[0].Answers[q].Categories == nil || rs[1].Answers[q].Error == "" ||
		rs[1].Answers[q].Categories != nil || rs[2].Answers[q].Categories == nil {
		t.Fatalf("requests %d, results %v", len(s.reqIDs)-n, rs)
	}
}

// TestHookRange: an answer out of range is a failed check: not sent, cause + fix, never cached; the
// org's "allow sending unchecked prompts" applies as for any failed check; a flag among the in-range answers blocks
// as sensitive data (never sendable anyway).
func TestHookRange(t *testing.T) {
	cause, fix := FailReason(&ckks.RangeError{Why: "past the bound"})
	if cause != "the check's answer was out of range" || !strings.HasPrefix(fix, "Remove unusual characters") {
		t.Fatalf("%q / %q", cause, fix)
	}
	t.Run("off", func(t *testing.T) {
		s, c := ready(t)
		_, lim := skew(t, s.response, 0, 0)
		bad, _ := skew(t, s.response, 0, -2*lim)
		s.response = bad
		in := HookIn{Prompt: "a question", Cwd: t.TempDir()}
		for range 2 {
			if out := c.Hook(context.Background(), in); out.Decision != "block" || out.Reason != NotSent(cause, fix, false) {
				t.Fatalf("%+v", out)
			}
		}
		if len(c.hookSeen()) != 0 {
			t.Fatal("a failed check was cached")
		}
	})
	t.Run("org allows", func(t *testing.T) {
		s, c := readyAllow(t, "1")
		noSleep(t)
		s.response = garbage(s.response, 7)
		in := HookIn{Prompt: "a question", Cwd: t.TempDir()}
		if out := c.Hook(context.Background(), in); out.Decision != "block" || out.Reason != NotSent(cause, fix, true) {
			t.Fatalf("first: %+v", out)
		}
		if out := c.Hook(context.Background(), in); out.Decision != "" || !strings.Contains(out.SystemMessage, "Sent without an Underseal check ("+cause+")") {
			t.Fatalf("again: %+v", out)
		}
	})
	t.Run("flag among them", func(t *testing.T) {
		s, c := readyAllow(t, "1")
		noSleep(t)
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "odd.txt"), []byte("~~~~~~~~"), 0o600)
		s.responses = [][]byte{s.response, garbage(s.response, 3)} // the prompt flagged (cat0), the file out of range
		in := HookIn{Prompt: "SSN 078-05-1120 and @odd.txt", Cwd: dir}
		for range 3 {
			if out := c.Hook(context.Background(), in); out.Decision != "block" || !strings.Contains(out.Reason, "sensitive data in your prompt (category 0)") ||
				strings.Contains(out.Reason, "anyway") {
				t.Fatalf("%+v", out)
			}
		}
		if len(c.hookSeen()) != 0 {
			t.Fatal("a request with an answer out of range was cached")
		}
	})
}
