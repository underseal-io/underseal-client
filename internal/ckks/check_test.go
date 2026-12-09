package ckks

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// checkCases is vectors/checks/checks.json: the check list and its golden request cases.
type checkCases struct {
	Checks []struct{ Code, Message string } `json:"checks"`
	Cases  []struct {
		Name    string  `json:"name"`
		File    string  `json:"file"`
		Plan    string  `json:"plan"`
		Splices [][]any `json:"splices"`
		Code    *string `json:"code"`
	} `json:"cases"`
}

func loadChecks(t *testing.T) checkCases {
	var c checkCases
	b, err := os.ReadFile(filepath.Join(vecRoot, "checks", "checks.json"))
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// spliced is a case's file: the base with its splices [start, end, hex] applied in order.
func spliced(t *testing.T, file string, splices [][]any) []byte {
	b, err := os.ReadFile(filepath.Join(vecRoot, file))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range splices {
		a, e := int(s[0].(float64)), int(s[1].(float64))
		rep, err := hexBytes(s[2].(string))
		if err != nil {
			t.Fatal(err)
		}
		b = append(append(append([]byte{}, b[:a]...), rep...), b[e:]...)
	}
	return b
}

func hexBytes(s string) ([]byte, error) {
	out := make([]byte, len(s)/2)
	for i := range out {
		var v byte
		for _, c := range s[2*i : 2*i+2] {
			d := strings.IndexRune("0123456789abcdef", c)
			if d < 0 {
				return nil, errors.New("splice hex")
			}
			v = v<<4 | byte(d)
		}
		out[i] = v
	}
	return out, nil
}

// TestChecksList: Checks is checks.json's list, in order.
func TestChecksList(t *testing.T) {
	c := loadChecks(t)
	if len(c.Checks) != len(Checks) {
		t.Fatalf("%d checks, checks.json has %d", len(Checks), len(c.Checks))
	}
	for i, x := range c.Checks {
		if x.Code != Checks[i].Code || x.Message != Checks[i].Message {
			t.Errorf("check %d: %q %q, checks.json %q %q", i, Checks[i].Code, Checks[i].Message, x.Code, x.Message)
		}
	}
}

// TestCheckCases: our files pass; every mutated file fails with its case's code.
// checkCase is one golden case: the file's bytes, the plan file it is checked against, and the code it must fail with
// (nil: passes).
type checkCase struct {
	name string
	buf  []byte
	plan string
	code *string
}

// allCases is checks.json's request cases plus the server key cases built here: a small server key on the live preset
// from a fixed master (relin and steps 2 and 5 at level 1), its plan written to dir, and one splice a case.
func allCases(t *testing.T, dir string) []checkCase {
	var out []checkCase
	for _, cs := range loadChecks(t).Cases {
		out = append(out, checkCase{cs.Name, spliced(t, cs.File, cs.Splices), filepath.Join(vecRoot, cs.Plan), cs.Code})
	}
	p := liveParams(t)
	rot := map[string]int{"2": 1, "5": 1}
	order := []string{"2", "relin", "5"}
	key := Keygen(p, bytes.Repeat([]byte{0x2a}, 32)).ServerKey(livePreset, tops(rot), 1, order)
	pl, _ := json.Marshal(map[string]any{"preset": livePreset, "layout": DigitLayout, "in_level": 22,
		"in_scale": 2113011712.9986672, "rot_levels": rot, "relin_top": 1, "order": order, "key_bytes": len(key)})
	plan := filepath.Join(dir, "plan-key.json")
	if err := os.WriteFile(plan, pl, 0o600); err != nil {
		t.Fatal(err)
	}
	hl := int(binary.LittleEndian.Uint32(key))
	head := string(key[4 : 4+hl])
	at := func(old string) int {
		i := strings.Index(head, old)
		if i < 0 {
			t.Fatalf("key header has no %q", old)
		}
		return 4 + i
	}
	rep := func(old, new string) []byte { // the first old in the header replaced by new (same length)
		i := at(old)
		return append(append(append([]byte{}, key[:i]...), new...), key[i+len(old):]...)
	}
	set := func(i int, b ...byte) []byte {
		out := bytes.Clone(key)
		copy(out[i:], b)
		return out
	}
	var meta struct {
		Meta struct {
			KeyID string `json:"key_id"`
			Keys  []struct {
				Step    any    `json:"step"`
				Galois  uint64 `json:"galois"`
				NDigits int    `json:"n_digits"`
			} `json:"keys"`
		} `json:"meta"`
	}
	if err := json.Unmarshal([]byte(head), &meta); err != nil {
		t.Fatal(err)
	}
	k0 := meta.Meta.Keys[0] // step 2
	g := fmt.Sprintf(`"galois": %d,`, k0.Galois)
	nd := fmt.Sprintf(`"n_digits": %d}`, k0.NDigits)
	seed := at(`"seed": "`) + 9
	shape := at(`"shape": [`) + 10
	code := func(c string) *string { return &c }
	hdr := binary.LittleEndian.AppendUint32(nil, uint32(hl+1))
	for _, c := range []struct {
		name string
		buf  []byte
		code *string
	}{
		{"our key", key, nil},
		{"one byte short", key[:len(key)-1], code("key_size")},
		{"header length one past the JSON", set(0, hdr...), code("key_header")},
		{"frames version 2", rep(`"v": 1`, `"v": 2`), code("key_version")},
		{"another preset", rep(`"`+livePreset+`"`, `"h16-g20-a31-l21"`), code("key_preset")},
		{"a key_id not lowercase hex", rep(meta.Meta.KeyID, "X"+meta.Meta.KeyID[1:]), code("key_id")},
		{"a step that is not the plan's", rep(`"step": 2,`, `"step": 3,`), code("key_steps")},
		{"a wrong galois element", rep(g, g[:len(g)-2]+string(nextDigit(g[len(g)-2]))+","), code("key_layout")},
		{"a wrong digit count", rep(nd, nd[:len(nd)-2]+string(nextDigit(nd[len(nd)-2]))+"}"), code("key_layout")},
		{"a seed that is not hex", set(seed, 'g'), code("key_seed")},
		{"an array one byte off", set(shape, nextDigit(key[shape])), code("key_arrays")},
		{"separators not the canonical ones", rep(`{"v": 1,`, `{"v" :1,`), code("key_spelling")},
		{"a value above its prime", set(4+hl, 0xff, 0xff, 0xff, 0xff), code("key_residue")},
	} {
		out = append(out, checkCase{"key: " + c.name, c.buf, plan, c.code})
	}
	return out
}

// nextDigit is another nonzero decimal digit.
func nextDigit(d byte) byte {
	if d == '9' {
		return '8'
	}
	return d + 1
}

func TestCheckCases(t *testing.T) {
	for _, cs := range allCases(t, t.TempDir()) {
		buf := cs.buf
		var pl CheckPlan
		b, err := os.ReadFile(cs.plan)
		if err != nil || json.Unmarshal(b, &pl) != nil {
			t.Fatal(cs.plan, err)
		}
		if IsServerKey(buf) != strings.HasPrefix(cs.name, "key: ") {
			t.Fatalf("%s: IsServerKey wrong", cs.name)
		}
		if IsServerKey(buf) {
			err = CheckKey(buf, &pl)
		} else {
			_, err = CheckRequest(buf, &pl)
			if cs.code == nil { // the plan-free checks default to the live layout: our request passes them too
				if _, err := CheckRequest(buf, nil); err != nil {
					t.Errorf("%s, plan-free: %v", cs.name, err)
				}
			}
		}
		var ce *CheckError
		switch {
		case cs.code == nil && err != nil:
			t.Errorf("%s: %v", cs.name, err)
		case cs.code != nil && (!errors.As(err, &ce) || ce.Code != *cs.code):
			t.Errorf("%s: want %s, got %v", cs.name, *cs.code, err)
		}
	}
}

// TestCheckPy: tools/check.py (stdlib Python) lists the same checks and gives every case the same answer.
func TestCheckPy(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	script := filepath.Join("..", "..", "tools", "check.py")
	out, err := exec.Command(py, script, "--list").Output()
	if err != nil {
		t.Fatal(err)
	}
	var list []struct{ Code, Message string }
	if err := json.Unmarshal(out, &list); err != nil || !reflect.DeepEqual(list, loadChecks(t).Checks) {
		t.Fatalf("check.py --list is not checks.json's list (%v)", err)
	}
	dir := t.TempDir()
	for i, cs := range allCases(t, dir) {
		f := filepath.Join(dir, "case.bin")
		if err := os.WriteFile(f, cs.buf, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(py, script, f, cs.plan).CombinedOutput()
		var ee *exec.ExitError
		switch {
		case cs.code == nil && err != nil:
			t.Errorf("case %d %s: %v %s", i, cs.name, err, out)
		case cs.code != nil && (!errors.As(err, &ee) || ee.ExitCode() != 1 || !strings.HasPrefix(string(out), *cs.code+": ")):
			t.Errorf("case %d %s: want %s, got %v %s", i, cs.name, *cs.code, err, out)
		}
	}
}
