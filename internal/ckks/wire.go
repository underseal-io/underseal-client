package ckks

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// PackRows: row r (values < 2^bits[r]) as N*bits[r] bits, little-endian bit order, each row from a
// byte boundary.
func PackRows(rows [][]uint64, widths []int) []byte {
	total := 0
	for r, row := range rows {
		total += (len(row)*widths[r] + 7) / 8
	}
	out := make([]byte, 0, total)
	for r, row := range rows {
		w := uint(widths[r])
		var acc uint64
		var nb uint
		for _, x := range row {
			acc |= x << nb
			nb += w
			for nb >= 8 {
				out = append(out, byte(acc))
				acc >>= 8
				nb -= 8
			}
		}
		if nb > 0 {
			out = append(out, byte(acc))
		}
	}
	return out
}

// UnpackRows inverts PackRows.
func UnpackRows(buf []byte, widths []int, n int) ([][]uint64, error) {
	out := make([][]uint64, len(widths))
	off := 0
	for r, w := range widths {
		nbytes := (n*w + 7) / 8
		if off+nbytes > len(buf) {
			return nil, fmt.Errorf("packed rows: short buffer")
		}
		src := buf[off : off+nbytes]
		row := make([]uint64, n)
		var acc uint64
		var nb, bi int
		mask := uint64(1)<<uint(w) - 1
		for i := range row {
			for nb < w {
				acc |= uint64(src[bi]) << uint(nb)
				bi++
				nb += 8
			}
			row[i] = acc & mask
			acc >>= uint(w)
			nb -= w
		}
		out[r] = row
		off += nbytes
	}
	return out, nil
}

// ---------------------------------------------------------------- frames: header JSON in its canonical spelling

// jobj is an ordered JSON object in the canonical header spelling: ", " / ": " separators, field order kept, non-ASCII
// escaped as \uXXXX, floats as PyFloat.
type jobj struct {
	keys []string
	vals []any
}

func obj(kv ...any) *jobj {
	o := &jobj{}
	for i := 0; i < len(kv); i += 2 {
		o.keys = append(o.keys, kv[i].(string))
		o.vals = append(o.vals, kv[i+1])
	}
	return o
}

// Array is one frames array: dtype string ("|u1", "<u2", ...) and shape, plus its raw little-endian bytes.
type Array struct {
	Dtype string
	Shape []int
	Data  []byte
}

func u8arrays(bs [][]byte) []Array {
	out := make([]Array, len(bs))
	for i, b := range bs {
		out[i] = Array{"|u1", []int{len(b)}, b}
	}
	return out
}

// FramesDump: u32 LE header length, JSON {"v": 1, "meta", "arrays"}, raw arrays.
func FramesDump(meta any, arrays []Array) []byte {
	specs := make([]any, len(arrays))
	for i, a := range arrays {
		specs[i] = obj("dtype", a.Dtype, "shape", a.Shape)
	}
	var sb strings.Builder
	pyJSON(&sb, obj("v", 1, "meta", meta, "arrays", specs))
	head := sb.String()
	n := 4 + len(head)
	for _, a := range arrays {
		n += len(a.Data)
	}
	out := make([]byte, 4, n)
	binary.LittleEndian.PutUint32(out, uint32(len(head)))
	out = append(out, head...)
	for _, a := range arrays {
		out = append(out, a.Data...)
	}
	return out
}

// FramesLoad parses a frames message -> (meta JSON, arrays).
func FramesLoad(buf []byte) (json.RawMessage, []Array, error) {
	if len(buf) < 4 {
		return nil, nil, fmt.Errorf("frames: short message")
	}
	n := int(binary.LittleEndian.Uint32(buf))
	if 4+n > len(buf) {
		return nil, nil, fmt.Errorf("frames: header past the end")
	}
	var h struct {
		V      int             `json:"v"`
		Meta   json.RawMessage `json:"meta"`
		Arrays []struct {
			Dtype string `json:"dtype"`
			Shape []int  `json:"shape"`
		} `json:"arrays"`
	}
	if err := json.Unmarshal(buf[4:4+n], &h); err != nil {
		return nil, nil, err
	}
	if h.V != 1 {
		return nil, nil, fmt.Errorf("frames: version %d", h.V)
	}
	off := 4 + n
	var out []Array
	for _, s := range h.Arrays {
		sz, err := dtypeSize(s.Dtype)
		if err != nil {
			return nil, nil, err
		}
		cnt := sz // bytes; every factor is checked against what is left, so the product never overflows
		for _, d := range s.Shape {
			if d < 0 {
				return nil, nil, fmt.Errorf("frames: negative shape %v", s.Shape)
			}
			if d > 0 && cnt > (len(buf)-off)/d {
				return nil, nil, fmt.Errorf("frames: array past the end")
			}
			cnt *= d
		}
		if cnt > len(buf)-off {
			return nil, nil, fmt.Errorf("frames: array past the end")
		}
		out = append(out, Array{s.Dtype, s.Shape, buf[off : off+cnt]})
		off += cnt
	}
	return h.Meta, out, nil
}

// dtypeSize is the item size of a dtype string ("|u1", "<u2", "<f8", ...).
func dtypeSize(dt string) (int, error) {
	if len(dt) < 3 || !strings.ContainsRune("<>|=", rune(dt[0])) || !strings.ContainsRune("uifcb", rune(dt[1])) {
		return 0, fmt.Errorf("frames: dtype %q", dt)
	}
	sz, err := strconv.Atoi(dt[2:])
	if err != nil || sz < 1 || sz > 16 {
		return 0, fmt.Errorf("frames: dtype %q", dt)
	}
	return sz, nil
}

func pyJSON(sb *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		sb.WriteString("null")
	case bool:
		if x {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case int:
		sb.WriteString(strconv.Itoa(x))
	case uint64:
		sb.WriteString(strconv.FormatUint(x, 10))
	case float64:
		sb.WriteString(PyFloat(x))
	case string:
		pyString(sb, x)
	case []int:
		sb.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(strconv.Itoa(e))
		}
		sb.WriteByte(']')
	case []any:
		sb.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				sb.WriteString(", ")
			}
			pyJSON(sb, e)
		}
		sb.WriteByte(']')
	case *jobj:
		sb.WriteByte('{')
		for i, k := range x.keys {
			if i > 0 {
				sb.WriteString(", ")
			}
			pyString(sb, k)
			sb.WriteString(": ")
			pyJSON(sb, x.vals[i])
		}
		sb.WriteByte('}')
	default:
		panic(fmt.Sprintf("pyJSON: %T", v))
	}
}

func pyString(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			sb.WriteString(`\"`)
		case r == '\\':
			sb.WriteString(`\\`)
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\r':
			sb.WriteString(`\r`)
		case r == '\t':
			sb.WriteString(`\t`)
		case r == '\b':
			sb.WriteString(`\b`)
		case r == '\f':
			sb.WriteString(`\f`)
		case r < 0x20 || (r >= 0x7f && r < 0x10000):
			if r < 0x7f {
				fmt.Fprintf(sb, `\u%04x`, r)
			} else {
				fmt.Fprintf(sb, `\u%04x`, r)
			}
		case r >= 0x10000:
			r -= 0x10000
			fmt.Fprintf(sb, `\u%04x\u%04x`, 0xD800+(r>>10), 0xDC00+(r&0x3FF))
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
}

// PyFloat is the canonical float spelling: shortest round-trip digits; fixed notation with a ".0" for integers when
// 1e-4 <= |x| < 1e16, else exponent form ("1e+16", "1.5e-05").
func PyFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f == 0:
		if math.Signbit(f) {
			return "-0.0"
		}
		return "0.0"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±XX
	mant, expS, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(expS)
	sign := ""
	if mant[0] == '-' {
		sign, mant = "-", mant[1:]
	}
	digits := strings.Replace(mant, ".", "", 1)
	if exp >= -4 && exp < 16 {
		var s string
		if exp >= 0 {
			if len(digits) <= exp+1 {
				s = digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
			} else {
				s = digits[:exp+1] + "." + digits[exp+1:]
			}
		} else {
			s = "0." + strings.Repeat("0", -exp-1) + digits
		}
		return sign + s
	}
	m := digits[:1]
	if len(digits) > 1 {
		m += "." + digits[1:]
	}
	es := fmt.Sprintf("%+03d", exp)
	return sign + m + "e" + es
}
