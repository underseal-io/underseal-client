package ckks

// The format checks (PROTOCOL.md, vectors/checks/checks.json): a server key file against its plan, and a
// POST /api/decisions body. Same order, codes and messages as tools/check.py and the server; golden cases in
// vectors/checks (check_test.go).

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/bits"
	"reflect"
	"strconv"
	"strings"
)

// Checks is the check list in order: code and message (checks.json "checks").
var Checks = []struct{ Code, Message string }{
	{"key_size", "the server key is not the plan's size (GET /api/plan key_bytes)"},
	{"key_header", "the server key does not start with the plan's u32 LE header length and a JSON frames header {v, meta, arrays}"},
	{"key_version", "the frames version is not 1"},
	{"key_preset", "the key's preset is not the plan's"},
	{"key_id", "key_id is not 16 lowercase hex characters"},
	{"key_steps", "the keys are not the plan's (rot_levels steps and relin, in the plan's order)"},
	{"key_layout", "a key's galois, top, rows, digits or n_digits, or the response key's n_digits, is not the plan's"},
	{"key_seed", "a seed is not 64 lowercase hex characters"},
	{"key_arrays", "the arrays are not one |u1 array per digit of its rows' packed size (prime bit widths x N / 8)"},
	{"key_spelling", "the header is not spelled as Python's json.dumps writes it (', ' and ': ' separators, field order, ASCII escapes)"},
	{"key_residue", "a packed value is not below its prime"},
	{"key_set", "the key set is not the plan's (GET /api/plan key_set)"},
	{"key_upload", "the uploaded key does not match its declared size and CRC32C; upload again"},
	{"req_shape", "the body is not [u32 LE length][sealed question][u32 LE length][frames header][ciphertexts]"},
	{"req_question", "the sealed question is not 1682 bytes to 1 MiB, or does not open to {model?, questions}"},
	{"req_questions", "questions is not 1 to max_questions named questions, or their tokens total over max_schema_question_tokens"},
	{"req_qname", "a question name is not 1 to 64 characters of A-Z a-z 0-9 _ -"},
	{"req_qtype", "a question type is not choice, score or noul"},
	{"req_criteria", "criteria is not 2 to max_options options (choice), 2 to 10 levels (score), or absent or {true, false} texts (noul), or instructions is empty"},
	{"req_model", "model is not ellie or ellie-<version>"},
	{"req_header", "the frames header is not one JSON object {v, meta: {k, layout, scans, subset_k, cts}, arrays} with no other fields"},
	{"req_version", "the frames version is not 1"},
	{"req_layout", "the layout is not the plan's (GET /api/plan layout)"},
	{"req_windows", "k is not a ciphertext count of 1 or more (even on hb-digit-v1: 2 ciphertexts a window)"},
	{"req_subset", "subset_k is not 6 on an hb-trace-v1 request, or is given on another layout"},
	{"req_scans", "scans is not 2 to 64 ciphertext counts of 1 or more (even on hb-digit-v1) summing to k"},
	{"req_cts", "the ciphertexts are not ceil(k / windows_per_ct), one array each"},
	{"req_level", "a ciphertext's level is not the plan's in_level"},
	{"req_scale", "a ciphertext's scale is not the plan's in_scale"},
	{"req_seed", "a ciphertext's seed is not 64 lowercase hex characters"},
	{"req_array", "a ciphertext array is not |u1 of the plan's ct_bytes"},
	{"req_length", "the body length is not its header's size plus its ciphertexts (Content-Length)"},
	{"req_residue", "a ciphertext value is not below its prime"},
}

// CheckError is a failed check: "<code>: <message> (<detail>)".
type CheckError struct{ Code, Detail string }

func (e *CheckError) Error() string {
	msg := e.Code
	for _, c := range Checks {
		if c.Code == e.Code {
			msg += ": " + c.Message
		}
	}
	if e.Detail != "" {
		msg += " (" + e.Detail + ")"
	}
	return msg
}

func failed(code, f string, a ...any) error { return &CheckError{code, fmt.Sprintf(f, a...)} }

// TraceK is the subset_k an hb-trace-v1 request must carry.
const TraceK = 6

// CheckPlan is the part of the public plan (GET /api/plan) the checks read. The wire sizes are optional (0: not
// given); when given they must equal what the checker computes, else the checker is older than the plan.
type CheckPlan struct {
	Preset       string         `json:"preset"`
	Layout       string         `json:"layout"`
	InLevel      int            `json:"in_level"`
	InScale      float64        `json:"in_scale"`
	RotLevels    map[string]int `json:"rot_levels"`
	RelinTop     int            `json:"relin_top"`
	Order        []string       `json:"order"`
	KeyBytes     int            `json:"key_bytes"`
	CtBytes      int            `json:"ct_bytes"`
	WindowsPerCt int            `json:"windows_per_ct"`
}

// ErrStale: the plan names a preset or size this checker does not compute (exit 2: update the client).
type ErrStale struct{ Msg string }

func (e *ErrStale) Error() string { return e.Msg + ": update the client" }

// IsServerKey tells a server key (frames with meta.keys) from a request body.
func IsServerKey(buf []byte) bool {
	h := buf[:min(len(buf), 1<<21)]
	return bytes.Contains(h, []byte(`"keys": [`)) && !bytes.Contains(h, []byte(`"cts": [`))
}

func hexN(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// residues: every value of the rows pids packed at buf[off:] is below its prime -> the offset after them.
func (p *Params) residues(buf []byte, off int, pids []int, code string) (int, error) {
	return p.residuesN(buf, off, pids, p.N, code)
}

// residuesN is residues on rows of n values (a subset upload: N / 2^TraceK).
func (p *Params) residuesN(buf []byte, off int, pids []int, n int, code string) (int, error) {
	for r, j := range pids {
		w, q := bits.Len64(p.Primes[j]), p.Primes[j]
		end := off + w*n/8
		rows, err := UnpackRows(buf[off:end], []int{w}, n)
		if err != nil {
			return 0, failed(code, "row %d", r)
		}
		for i, v := range rows[0] {
			if v >= q {
				return 0, failed(code, "row %d (prime %d), value %d", r, q, i)
			}
		}
		off = end
	}
	return off, nil
}

func (p *Params) packedSize(pids []int) int {
	n := 0
	for _, b := range p.PrimeBits(pids) {
		n += b * p.N / 8
	}
	return n
}

type keyHead struct {
	V    any `json:"v"`
	Meta struct {
		Preset string `json:"preset"`
		KeyID  string `json:"key_id"`
		Keys   []struct {
			Step    any    `json:"step"`
			Galois  any    `json:"galois"`
			Seed    string `json:"seed"`
			Top     *int   `json:"top"`
			Rows    []int  `json:"rows"`
			Digits  []int  `json:"digits"`
			NDigits *int   `json:"n_digits"`
		} `json:"keys"`
		Out *struct {
			Seed    string `json:"seed"`
			NDigits *int   `json:"n_digits"`
		} `json:"out"`
	} `json:"meta"`
	Arrays []struct {
		Dtype string `json:"dtype"`
		Shape []int  `json:"shape"`
	} `json:"arrays"`
}

func stepName(s any) string {
	switch x := s.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(s)
}

// CheckKey runs the key checks on a server key file against its plan.
func CheckKey(buf []byte, pl *CheckPlan) error {
	p, err := Preset(pl.Preset)
	if err != nil {
		return &ErrStale{fmt.Sprintf("preset %q is not one this checker knows", pl.Preset)}
	}
	tops := map[int]int{}
	var steps []int
	for k, v := range pl.RotLevels {
		s, err := strconv.Atoi(k)
		if err != nil {
			return &ErrStale{fmt.Sprintf("plan rotation %q", k)}
		}
		tops[s] = v
		steps = append(steps, s)
	}
	names := WireOrder(pl.Order, steps)
	var metas []KeyMeta
	var arrays [][]int
	for _, n := range names {
		top, step, gal := pl.RelinTop, any("relin"), any(nil)
		if n != "relin" {
			s, _ := strconv.Atoi(n)
			top, step, gal = tops[s], s, p.GaloisElement(s)
		}
		rows, digs := p.KeyLive(top)
		maxN := 0
		for _, i := range digs {
			maxN = max(maxN, p.KeyDigitSpecial(top, i))
		}
		pos := append(append([]int{}, rows...), p.PPids()[:maxN]...)
		metas = append(metas, KeyMeta{step, gal, "", top, pos, digs, len(p.KeyDigitsAt(top))})
		for _, i := range digs {
			arrays = append(arrays, pos[:len(rows)+p.KeyDigitSpecial(top, i)])
		}
	}
	nout := 0
	for _, j := range p.LevelPids(1) {
		nout += (bits.Len64(p.Primes[j]) + OutDigitBits - 1) / OutDigitBits
	}
	for range nout {
		arrays = append(arrays, p.OutPids())
	}
	specs := make([]any, len(arrays))
	for i, a := range arrays {
		specs[i] = obj("dtype", "|u1", "shape", []int{p.packedSize(a)})
	}
	head := func(kid string, seeds []string, oseed string) string {
		ks := make([]any, len(metas))
		for i, m := range metas {
			m.Seed = seeds[i]
			ks[i] = m.json()
		}
		var sb strings.Builder
		pyJSON(&sb, obj("v", 1, "meta", obj("preset", pl.Preset, "key_id", kid, "keys", ks, "out", obj("seed", oseed, "n_digits", nout)), "arrays", specs))
		return sb.String()
	}
	zero := make([]string, len(metas))
	for i := range zero {
		zero[i] = strings.Repeat("0", 64)
	}
	total := 4 + len(head(strings.Repeat("0", 16), zero, zero[0]))
	for _, a := range arrays {
		total += p.packedSize(a)
	}
	if pl.KeyBytes != 0 && pl.KeyBytes != total {
		return &ErrStale{fmt.Sprintf("this checker's %s key is %d bytes, the plan's is %d", pl.Preset, total, pl.KeyBytes)}
	}
	if len(buf) != total {
		return failed("key_size", "%d bytes, the plan's key is %d", len(buf), total)
	}
	hl, hwant := int(binary.LittleEndian.Uint32(buf)), total-4
	for _, a := range arrays {
		hwant -= p.packedSize(a)
	}
	if hl != hwant {
		return failed("key_header", "header length %d, the plan's is %d", hl, hwant)
	}
	var h keyHead
	if json.Unmarshal(buf[4:4+hl], &h) != nil || h.Meta.Out == nil || h.Meta.Out.NDigits == nil || h.V == nil {
		return failed("key_header", "")
	}
	for _, k := range h.Meta.Keys {
		if k.Step == nil || k.Top == nil || k.Rows == nil || k.Digits == nil || k.NDigits == nil {
			return failed("key_header", "")
		}
	}
	m := h.Meta
	if h.V != 1.0 {
		return failed("key_version", "v %v", h.V)
	}
	if m.Preset != pl.Preset {
		return failed("key_preset", "%q, the plan's is %q", m.Preset, pl.Preset)
	}
	if !hexN(m.KeyID, 16) {
		return failed("key_id", "%q", m.KeyID)
	}
	got := make([]string, len(m.Keys))
	for i, k := range m.Keys {
		got[i] = stepName(k.Step)
	}
	if !reflect.DeepEqual(got, names) {
		return failed("key_steps", "%v, the plan's are %v", got, names)
	}
	for i, k := range m.Keys {
		e := metas[i]
		g := any(nil)
		if f, ok := k.Galois.(float64); ok {
			g = uint64(f)
		}
		if g != e.Galois || *k.Top != e.Top || !reflect.DeepEqual(k.Rows, e.Rows) || !reflect.DeepEqual(k.Digits, e.Digits) || *k.NDigits != e.NDigits {
			return failed("key_layout", "key %s", got[i])
		}
	}
	if *m.Out.NDigits != nout {
		return failed("key_layout", "the response key")
	}
	seeds := make([]string, len(m.Keys))
	for i, k := range m.Keys {
		seeds[i] = k.Seed
	}
	for _, s := range append(seeds, m.Out.Seed) {
		if !hexN(s, 64) {
			return failed("key_seed", "%q", s)
		}
	}
	ok := len(h.Arrays) == len(arrays)
	for i := 0; ok && i < len(arrays); i++ {
		ok = h.Arrays[i].Dtype == "|u1" && reflect.DeepEqual(h.Arrays[i].Shape, []int{p.packedSize(arrays[i])})
	}
	if !ok {
		return failed("key_arrays", "%d arrays, the plan's are %d", len(h.Arrays), len(arrays))
	}
	if string(buf[4:4+hl]) != head(m.KeyID, seeds, m.Out.Seed) {
		return failed("key_spelling", "")
	}
	off := 4 + hl
	for _, a := range arrays {
		if off, err = p.residues(buf, off, a, "key_residue"); err != nil {
			return err
		}
	}
	return nil
}

type reqHead struct {
	V    int `json:"v"`
	Meta struct {
		K       int    `json:"k"`
		Layout  string `json:"layout"`
		Scans   []int  `json:"scans"`
		SubsetK *int   `json:"subset_k"`
		Cts     []struct {
			Seed  string  `json:"seed"`
			Level int     `json:"level"`
			Scale float64 `json:"scale"`
		} `json:"cts"`
	} `json:"meta"`
	Arrays []struct {
		Dtype string `json:"dtype"`
		Shape []int  `json:"shape"`
	} `json:"arrays"`
}

// CheckRequest runs the request checks on a POST /api/decisions body; pl nil runs the plan-free ones only (note says so).
func CheckRequest(buf []byte, pl *CheckPlan) (note string, err error) {
	if len(buf) < 4 {
		return "", failed("req_shape", "")
	}
	ql := int(binary.LittleEndian.Uint32(buf))
	if ql < 1682 || ql > 1<<20 {
		return "", failed("req_question", "%d bytes", ql)
	}
	if len(buf) < 8+ql {
		return "", failed("req_shape", "")
	}
	hl, off := int(binary.LittleEndian.Uint32(buf[4+ql:])), 8+ql
	if len(buf) < off+hl {
		return "", failed("req_shape", "")
	}
	var h reqHead
	d := json.NewDecoder(bytes.NewReader(buf[off : off+hl]))
	d.DisallowUnknownFields()
	if d.Decode(&h) != nil || d.More() {
		return "", failed("req_header", "")
	}
	off += hl
	m := h.Meta
	if h.V != 1 {
		return "", failed("req_version", "v %d", h.V)
	}
	layout := DigitLayout // plan-free: the layout this client sends
	if pl != nil {
		layout = pl.Layout
	}
	if m.Layout != layout {
		return "", failed("req_layout", "%q", m.Layout)
	}
	if m.K < 1 || (m.Layout == DigitLayout && m.K%2 != 0) {
		return "", failed("req_windows", "k %d (hb-digit-v1: 2 ciphertexts a window)", m.K)
	}
	if (m.SubsetK != nil) != (m.Layout == TraceLayout) || (m.SubsetK != nil && *m.SubsetK != TraceK) {
		sk := "absent"
		if m.SubsetK != nil {
			sk = strconv.Itoa(*m.SubsetK)
		}
		return "", failed("req_subset", "layout %s, subset_k %s", m.Layout, sk)
	}
	if m.Scans != nil {
		ok, sum := len(m.Scans) >= 2 && len(m.Scans) <= 64, 0
		for _, s := range m.Scans {
			ok, sum = ok && s >= 1 && (m.Layout != DigitLayout || s%2 == 0), sum+s
		}
		if !ok || sum != m.K {
			return "", failed("req_scans", "%v, k %d", m.Scans, m.K)
		}
	}
	if pl == nil {
		if len(m.Cts) != len(h.Arrays) || len(m.Cts) < 1 {
			return "", failed("req_cts", "")
		}
		size := off
		for i, c := range m.Cts {
			if !hexN(c.Seed, 64) {
				return "", failed("req_seed", "ciphertext %d", i)
			}
			if a := h.Arrays[i]; a.Dtype != "|u1" || len(a.Shape) != 1 {
				return "", failed("req_array", "ciphertext %d", i)
			}
			size += h.Arrays[i].Shape[0]
		}
		if len(buf) != size {
			return "", failed("req_length", "%d bytes", len(buf))
		}
		return "plan-free checks only: give the plan for the ciphertext count, level, scale, sizes and values", nil
	}
	p, err := Preset(pl.Preset)
	if err != nil {
		return "", &ErrStale{fmt.Sprintf("preset %q is not one this checker knows", pl.Preset)}
	}
	lv := pl.InLevel
	wpc, ctb := 1, p.packedSize(p.LevelPids(lv))>>TraceK // one window a ciphertext, N / 2^TraceK coefficients a row
	if (pl.WindowsPerCt != 0 && pl.WindowsPerCt != wpc) || (pl.CtBytes != 0 && pl.CtBytes != ctb) {
		return "", &ErrStale{fmt.Sprintf("this checker's %s ciphertext is %d bytes for %d windows, the plan's %d for %d", pl.Preset, ctb, wpc, pl.CtBytes, pl.WindowsPerCt)}
	}
	n := (m.K + wpc - 1) / wpc
	if len(m.Cts) != n || len(h.Arrays) != n {
		return "", failed("req_cts", "%d ciphertexts, %d arrays; k %d windows are %d", len(m.Cts), len(h.Arrays), m.K, n)
	}
	for i, c := range m.Cts {
		a := h.Arrays[i]
		switch {
		case c.Level != lv:
			return "", failed("req_level", "ciphertext %d: %d, the plan's is %d", i, c.Level, lv)
		case c.Scale != pl.InScale:
			return "", failed("req_scale", "ciphertext %d: %s, the plan's is %s", i, PyFloat(c.Scale), PyFloat(pl.InScale))
		case !hexN(c.Seed, 64):
			return "", failed("req_seed", "ciphertext %d", i)
		case a.Dtype != "|u1" || !reflect.DeepEqual(a.Shape, []int{ctb}):
			return "", failed("req_array", "ciphertext %d: %s %v, the plan's is [%d]", i, a.Dtype, a.Shape, ctb)
		}
	}
	if len(buf) != off+n*ctb {
		return "", failed("req_length", "%d bytes, k %d windows are %d", len(buf), m.K, off+n*ctb)
	}
	for range n {
		if off, err = p.residuesN(buf, off, p.LevelPids(lv), p.N>>TraceK, "req_residue"); err != nil {
			return "", err
		}
	}
	return "", nil
}
