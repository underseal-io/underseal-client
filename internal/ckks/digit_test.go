package ckks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// TestDigitVectors (hb-digit-v1): a fresh key's grouped payload for two texts, by sha256 (two ciphertexts a window, A
// then B; k and scans count ciphertexts; no subset_k), the slot vectors and encoded integers by sha256, each window
// back out of its encoding (DigitUnplace), and the full live server key set by sha256.
func TestDigitVectors(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(vecRoot, "digit-"+livePreset, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Plan struct {
			Layout    string         `json:"layout"`
			InLevel   int            `json:"in_level"`
			InScale   float64        `json:"in_scale"`
			RotLevels map[string]int `json:"rot_levels"`
			RelinTop  int            `json:"relin_top"`
			Order     []string       `json:"order"`
		} `json:"public_plan"`
		Texts   []string `json:"texts"`
		Windows []int    `json:"windows"`
		Client  struct {
			Master string `json:"master"`
		} `json:"client"`
		Sha256 struct {
			Slots   string `json:"packed_slots_f64"`
			Encoded string `json:"encoded_coeffs"`
			Payload string `json:"payload"`
		} `json:"sha256"`
		PayloadBytes int `json:"payload_bytes"`
		Decoded      struct {
			Windows []struct {
				Sha256 string `json:"sha256"`
			} `json:"windows"`
		} `json:"decoded"`
		Served struct {
			Bytes  int    `json:"bytes"`
			Sha256 string `json:"sha256"`
		} `json:"served_key_set"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if d.Plan.Layout != DigitLayout {
		t.Fatalf("layout %s", d.Plan.Layout)
	}
	p := liveParams(t)
	k := 6
	var texts [][]byte
	for _, s := range d.Texts {
		texts = append(texts, []byte(s))
	}
	scans, wins, err := TraceWindows(texts)
	if err != nil || !reflect.DeepEqual(scans, d.Windows) {
		t.Fatalf("windows %v want %v (%v)", scans, d.Windows, err)
	}
	// placement: A then B a window
	var slots []float64
	var vs [][]float64
	for _, w := range wins {
		a, b, err := DigitPlace(w, p.Slots, k)
		if err != nil {
			t.Fatal(err)
		}
		vs = append(vs, a, b)
		slots = append(append(slots, a...), b...)
	}
	if got := shaHex(f64bytes(slots)); got != d.Sha256.Slots {
		t.Fatalf("placement sha256 %s", got)
	}
	// encode, then each window back out of its integers (decode -> nearest digit node)
	var enc []int64
	var ms [][]int64
	for _, v := range vs {
		z := make([]complex128, len(v))
		for i, x := range v {
			z[i] = complex(x, 0)
		}
		m, err := p.EncodeCoeffs(z, d.Plan.InScale)
		if err != nil {
			t.Fatal(err)
		}
		ms = append(ms, m)
		enc = append(enc, m...)
	}
	if got := shaHex(i64bytes(enc)); got != d.Sha256.Encoded {
		t.Fatalf("encoded sha256 %s", got)
	}
	for i, w := range wins {
		var ab [2][]float64
		for j := range ab {
			c := make([]float64, p.N)
			for x, v := range ms[2*i+j] {
				c[x] = float64(v)
			}
			for _, z := range p.DecodeCoeffs(c, d.Plan.InScale) {
				ab[j] = append(ab[j], real(z))
			}
		}
		got, worst, err := DigitUnplace(ab[0], ab[1], p.Slots, k)
		want := append(bytes.Clone(w), make([]byte, WinBytes-len(w))...)
		if err != nil || !bytes.Equal(got, want) || shaHex(got) != d.Decoded.Windows[i].Sha256 || worst > 1e-3 {
			t.Fatalf("window %d decodes wrong (err %v, worst %g)", i, err, worst)
		}
	}
	// payload: a fresh key encrypting right after keygen; the wire's scans count ciphertexts
	sk := Keygen(p, unhex(d.Client.Master))
	var cts []Ciphertext
	for _, m := range ms {
		cts = append(cts, sk.EncryptCoeffs(sk.rand, m, d.Plan.InLevel, d.Plan.InScale))
	}
	wire := []int{}
	for _, s := range scans {
		wire = append(wire, 2*s)
	}
	pay := p.Payload(DigitLayout, len(cts), wire, cts, k)
	if got := shaHex(pay); got != d.Sha256.Payload || len(pay) != d.PayloadBytes {
		t.Fatalf("payload: %d B sha256 %s", len(pay), got)
	}
	if testing.Short() {
		t.Skip("short: the 315 MB server key set skipped")
	}
	// the live server key set, from the plan alone (a fresh keygen)
	t0 := time.Now()
	key := Keygen(p, unhex(d.Client.Master)).ServerKey(livePreset, tops(d.Plan.RotLevels), d.Plan.RelinTop, d.Plan.Order)
	h := sha256.Sum256(key)
	if len(key) != d.Served.Bytes || hex.EncodeToString(h[:]) != d.Served.Sha256 {
		t.Fatalf("server key set: %d B sha %x, want %d B %s", len(key), h, d.Served.Bytes, d.Served.Sha256)
	}
	t.Logf("server key set: %d B identical (%v)", len(key), time.Since(t0))
}
