package ckks

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"
)

// The known-answer tests: the live preset's parameters, the key derivation from a fixed master, the primitives (ChaCha,
// seeds, sampling, NTT, Galois permutation) by sha256, and decryption of responses sealed in the test on dummy scores.

const vecRoot = "../../vectors"

// livePreset is the preset the service runs.
const livePreset = "h16-g20-a31-l22"

type fileSpec struct {
	Dtype  string `json:"dtype"`
	Shape  []int  `json:"shape"`
	Bytes  int    `json:"bytes"`
	Sha256 string `json:"sha256"`
}

type manifest struct {
	Preset string              `json:"preset"`
	Files  map[string]fileSpec `json:"files"`
	Params struct {
		Primes          []uint64          `json:"primes"`
		Roots           []uint64          `json:"roots_2n"`
		SpecialPerLevel []int             `json:"special_per_level"`
		KeyDigits       [][]int           `json:"key_digits"`
		KeyGadget       *int              `json:"key_gadget"`
		Gadgets         []json.RawMessage `json:"gadgets"` // per top: [digits, special count]
	} `json:"params"`
	Client struct {
		Master        string `json:"master"`
		ServerKeyID   string `json:"server_key_id"`
		RandOutMaster string `json:"rand_out_master"`
	} `json:"client"`
}

func loadManifest(t *testing.T, preset string) *manifest {
	b, err := os.ReadFile(filepath.Join(vecRoot, preset, "manifest.json"))
	if err != nil {
		t.Fatalf("no vectors for %s: %v", preset, err)
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return &m
}

// same checks got against vector file name byte for byte.
func (m *manifest) same(t *testing.T, name string, got []byte) {
	t.Helper()
	f, ok := m.Files[name]
	if !ok {
		t.Fatalf("no vector %s", name)
	}
	want, err := os.ReadFile(filepath.Join(vecRoot, m.Preset, name+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(want)
	if hex.EncodeToString(h[:]) != f.Sha256 || len(want) != f.Bytes {
		t.Fatalf("%s: the file does not match its manifest entry", name)
	}
	if !bytes.Equal(got, want) {
		i := 0
		for i < len(want) && i < len(got) && want[i] == got[i] {
			i++
		}
		t.Fatalf("%s: differs at byte %d (len got %d want %d)", name, i, len(got), len(want))
	}
}

func shaHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func f64s(b []byte) []float64 {
	out := make([]float64, len(b)/8)
	for i := range out {
		out[i] = math.Float64frombits(binary.LittleEndian.Uint64(b[8*i:]))
	}
	return out
}

func f64bytes(v []float64) []byte {
	var out []byte
	for _, x := range v {
		out = binary.LittleEndian.AppendUint64(out, math.Float64bits(x))
	}
	return out
}

func i64bytes(v []int64) []byte {
	var out []byte
	for _, x := range v {
		out = binary.LittleEndian.AppendUint64(out, uint64(x))
	}
	return out
}

func unhex(s string) []byte { b, _ := hex.DecodeString(s); return b }

func tops(m map[string]int) map[int]int {
	out := map[int]int{}
	for k, v := range m {
		s, _ := strconv.Atoi(k)
		out[s] = v
	}
	return out
}

func i8bytes(v []int64) []byte {
	out := make([]byte, len(v))
	for i, x := range v {
		out[i] = byte(int8(x))
	}
	return out
}

func u32bytes(rows [][]uint64) []byte {
	var out []byte
	for _, r := range rows {
		for _, v := range r {
			out = binary.LittleEndian.AppendUint32(out, uint32(v))
		}
	}
	return out
}

func liveParams(t testing.TB) *Params {
	t.Helper()
	p, err := Preset(livePreset)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParams(t *testing.T) {
	m := loadManifest(t, livePreset)
	p := liveParams(t)
	if len(p.Primes) != len(m.Params.Primes) {
		t.Fatalf("primes %v want %v", p.Primes, m.Params.Primes)
	}
	for i := range p.Primes {
		if p.Primes[i] != m.Params.Primes[i] || primitiveRoot2N(p.Primes[i], p.N) != m.Params.Roots[i] {
			t.Fatalf("prime %d: %d want %d", i, p.Primes[i], m.Params.Primes[i])
		}
	}
	for l, s := range m.Params.SpecialPerLevel {
		if p.special[l] != s {
			t.Fatalf("special(%d) = %d want %d", l, p.special[l], s)
		}
	}
	if (m.Params.KeyGadget == nil) != (p.KeyGadget == 0) || (m.Params.KeyGadget != nil && *m.Params.KeyGadget != p.KeyGadget) {
		t.Fatalf("key gadget %d want %v", p.KeyGadget, m.Params.KeyGadget)
	}
	for top, raw := range m.Params.Gadgets { // the per-key gadget: digits and special primes of each key top
		var pair []json.RawMessage
		var digs [][]int
		var ns int
		if json.Unmarshal(raw, &pair) != nil || len(pair) != 2 || json.Unmarshal(pair[0], &digs) != nil ||
			json.Unmarshal(pair[1], &ns) != nil {
			t.Fatalf("gadget %d: %s", top, raw)
		}
		if !reflect.DeepEqual(p.KeyDigitsAt(top), digs) || p.KeyDigitSpecial(top, 0) != ns {
			t.Fatalf("gadget(%d) = %v, %d special; want %v, %d", top, p.KeyDigitsAt(top), p.KeyDigitSpecial(top, 0), digs, ns)
		}
	}
}

// TestPRNG: ChaCha20 blocks, the seed derivation and the samplers on fixed seeds.
func TestPRNG(t *testing.T) {
	p := liveParams(t)
	var buf bytes.Buffer
	for _, b := range ChaChaBlocks(unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), 7, 3, 1, []uint32{0, 1, 5}) {
		binary.Write(&buf, binary.LittleEndian, b)
	}
	if got := hex.EncodeToString(buf.Bytes()); got != "eb2eb8c9af0f19909c242b976e30f557c38324818f3467ad877cb4ab16270a75"+
		"b568fd2175b6476921454b966cf9ade6428cc45718c332c84178214042de886cbc6aae3699e75dd020c8dafba5b16e48dd4ba6aad52c0096"+
		"00b87fb87711ba519d81c3b779f430a1d77776ed64aaa7b44ba2bb7c977d1d0e6e6b9cdae7380cc04a55773f41559a94ddb91da0dd970d2e"+
		"9011ff9bc57594067c06a09935eaf44fbf08028a397804402c9c93d8b58bf55cd348176a6d1eab75f87de97d144af4a7" {
		t.Fatalf("chacha blocks %s", got)
	}
	master := unhex("6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283")
	r := RandFromSeed(master)
	for _, s := range [][2]string{
		{"secret", "d4605f6c8e287ba732d0dcee550129dbb79d85fa8a58a3d8d32dae4de40620f0"},
		{"key_id", "3fdc774402446bda84084462a7bbe8f5da089b60fae7ee88806205509a973197"},
		{"ct_a", "efbeafbc6ebbd11179fa16dade056698fd427b8fbaf8c95ea0e1b8b9ffd45ec0"},
		{"error", "0b7cf868dfaa921dd258e30dde3640f79ddc1ab21a0d68f5e00e0e8b86d69709"},
		{"", "f22ee11c2f3e69431e4e29431e8d870ce02b94353b497cf1469953eb48a0fed1"},
	} {
		if got := hex.EncodeToString(r.FreshSeed(s[0])); got != s[1] {
			t.Fatalf("fresh seed %q = %s want %s", s[0], got, s[1])
		}
	}
	r = RandFromSeed(master)
	seed := unhex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
	pids := []int{0, 1, 2, 3, 4, 5, 6, 7, 8}
	for _, c := range []struct {
		name string
		b    []byte
		want string
	}{
		{"ternary", i8bytes(r.Ternary(p.N)), "5a6b8415c13379c03c41152c726835f9b3e904f4f5015f4a332bc81500b7f4ab"},
		{"error", i8bytes(r.Error(p.N)), "452c99387701c0487319a1cc4ffe2b540ecaabf3858d98bc00d48c240e5fc0c8"},
		{"expand ct", u32bytes(p.ExpandUniform(seed, DomCtA, 0, pids)), "59cdb7a63026af56cde7a17c2f62058fd1574273c34dd2be05f626d472a2fa38"},
		{"expand key 1", u32bytes(p.ExpandUniform(seed, DomKeyA, 1, pids)), "025e7b14ea41a14e6cc8c0390aa59d1eba1b74a1c0416ebb6e150de3f855af69"},
	} {
		if got := shaHex(c.b); got != c.want {
			t.Fatalf("%s: sha256 %s want %s", c.name, got, c.want)
		}
	}
}

// TestNTT: the forward NTT of fixed rows by sha256, the inverse back to them, and the Galois permutation for 3.
func TestNTT(t *testing.T) {
	p := liveParams(t)
	pids := []int{0, 1, 2, 3, 4, 5, 6, 7, 8}
	in := p.ExpandUniform(unhex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"), DomCtA, 0, pids)
	rows := make([][]uint64, len(pids))
	for r, pid := range pids {
		rows[r] = slices.Clone(in[r])
		p.NTT(rows[r], pid)
	}
	if got := shaHex(u32bytes(rows)); got != "0ac9c42e2c698b59d2854c78f61c00122e8dcc026bbe340c11040d678a3c3d20" {
		t.Fatalf("ntt sha256 %s", got)
	}
	for r, pid := range pids {
		p.INTT(rows[r], pid)
		if !slices.Equal(rows[r], in[r]) {
			t.Fatalf("intt row %d", r)
		}
	}
	g := p.GaloisElement(3)
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, p.GaloisPerm(g))
	if got := shaHex(buf.Bytes()); g != 125 || got != "c9f5faf36b1bd7fec776227410d077637eaa71f638c0eb2b4e0cb07f7b51eb47" {
		t.Fatalf("galois element %d, perm sha256 %s", g, got)
	}
}

// TestEncode: encode then decode returns the values (float64 FFT, so within a tolerance).
func TestEncode(t *testing.T) {
	p := liveParams(t)
	rng := rand.New(rand.NewPCG(3, 4))
	vals := make([]complex128, p.Slots)
	for i := range vals {
		vals[i] = complex(rng.Float64()*2-1, rng.Float64()*2-1)
	}
	const scale = 1 << 30
	m, err := p.EncodeCoeffs(vals, scale)
	if err != nil {
		t.Fatal(err)
	}
	f := make([]float64, len(m))
	for i, v := range m {
		f[i] = float64(v)
	}
	worst := 0.0
	for i, z := range p.DecodeCoeffs(f, scale) {
		worst = math.Max(worst, math.Abs(real(z)-real(vals[i]))+math.Abs(imag(z)-imag(vals[i])))
	}
	if worst > 1e-6 {
		t.Fatalf("decode off by %g", worst)
	}
}

// sealed is a response frame on dummy scores under sk's response secret (n0 512, n1 8192: the response's dimensions).
func sealed(t testing.TB, p *Params, sk *SecretKey, scores []float64, meta map[string]any, seed uint64) []byte {
	t.Helper()
	b, err := p.SealScores(sk.Out, scores, 1<<36, 512, OutN, meta, seed)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestClientFlow: keygen from a fixed master (secret, response secret, key id), then responses sealed on dummy scores
// decrypt to them: an option answer, a category answer's flags, and scans sent together split per scan.
func TestClientFlow(t *testing.T) {
	m := loadManifest(t, livePreset)
	p := liveParams(t)
	sk := Keygen(p, unhex(m.Client.Master))
	m.same(t, "secret_coeffs", i8bytes(sk.Coeffs))
	m.same(t, "out_secret_embedded", i8bytes(sk.Out))
	if sk.KeyID != m.Client.ServerKeyID {
		t.Fatalf("key_id %s want %s", sk.KeyID, m.Client.ServerKeyID)
	}
	if hex.EncodeToString(sk.rand.OutMaster()) != m.Client.RandOutMaster {
		t.Fatal("rand_out master")
	}
	scores := []float64{-1.25, 2.5, 0.75}
	resp, err := ParseResponse(sealed(t, p, sk, scores, nil, 1))
	if err != nil {
		t.Fatal(err)
	}
	z, err := p.OutOpen(resp, sk.Out, len(scores))
	if err != nil {
		t.Fatal(err)
	}
	for i := range z {
		if math.Abs(z[i]-scores[i]) > 1e-3 {
			t.Fatalf("score %d: %g want %g", i, z[i], scores[i])
		}
	}
	if a, _ := Answer(z); a != 1 || resp.Readout != "option" {
		t.Fatalf("answer %d readout %q, want 1 option", a, resp.Readout)
	}
	// a category answer: readout and cats in the header
	r2, err := ParseResponse(sealed(t, p, sk, []float64{0.5, -0.5}, map[string]any{"readout": "tokenpool",
		"cats": []string{"cat0", "cat1"}, "names": []string{"category 0", "category 1"}}, 2))
	if err != nil {
		t.Fatal(err)
	}
	z2, err := p.OutOpen(r2, sk.Out, len(r2.Cats))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{"cat0": true, "cat1": false}; !maps.Equal(Flags(r2.Cats, z2), want) {
		t.Fatalf("flags %v want %v", Flags(r2.Cats, z2), want)
	}
	// scans sent together: one response a scan
	var parts [][]byte
	for i := range 3 {
		parts = append(parts, sealed(t, p, sk, []float64{0.5 * float64(i), 0.6}, nil, uint64(10+i)))
	}
	all := ScansDump(parts)
	got, err := SplitScans(all, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i, part := range got {
		if !bytes.Equal(part, parts[i]) {
			t.Fatalf("scan %d differs after the split", i)
		}
		r, err := ParseResponse(part)
		if err != nil {
			t.Fatal(err)
		}
		zg, err := p.OutOpen(r, sk.Out, 2)
		if a, _ := Answer(zg); err != nil || a != []int{1, 1, 0}[i] {
			t.Fatalf("scan %d answer %d (%v)", i, a, err)
		}
	}
	if _, err := SplitScans(all, 2); err == nil {
		t.Fatal("a response for 3 scans split as 2")
	}
	if _, err := SplitScans(parts[0], 2); err == nil {
		t.Fatal("one answer split as 2")
	}
}

func TestPyFloat(t *testing.T) {
	for f, want := range map[float64]string{1073698817.0: "1073698817.0", 268448512.32886463: "268448512.32886463",
		1e16: "1e+16", 1.5e-5: "1.5e-05", 0.0001: "0.0001", 123456789012345678: "1.2345678901234568e+17", -2.5: "-2.5",
		1e15: "1000000000000000.0", 0.1: "0.1"} {
		if got := PyFloat(f); got != want {
			t.Errorf("PyFloat(%v) = %s want %s", f, got, want)
		}
	}
}

func TestPublicIDStable(t *testing.T) {
	p := liveParams(t)
	sk := Keygen(p, make([]byte, 32))
	a := sk.PublicID(livePreset)
	_ = sk.ServerKey(livePreset, map[int]int{1: 2}, 2, nil)
	if !bytes.Equal(a, sk.PublicID(livePreset)) {
		t.Fatal("public id changed after a server key draw")
	}
}

// TestLivePresetPrimes: the live preset's Q and P primes (N 2^16, 23 31-bit Q primes, 16 special primes, gadget 888),
// input level 22.
func TestLivePresetPrimes(t *testing.T) {
	p := liveParams(t)
	want := []uint64{2147352577, 2146959361, 2146041857, 2144468993, 2142502913, 2135818241, 2135162881, 2135031809,
		2134638593, 2132279297, 2130706433, 2130444289, 2128740353, 2126118913, 2125725697, 2121793537, 2120482817,
		2119303169, 2117468161, 2114977793, 2114191361, 2113929217, 2113011713, 2112225281, 2109603841, 2108817409,
		2107506689, 2107113473, 2106458113, 2102788097, 2102132737, 2100953089, 2099249153, 2098593793, 2096889857,
		2095710209, 2095054849, 2094661633, 2094530561}
	if !slices.Equal(p.Primes, want) {
		t.Fatalf("primes %v, want %v", p.Primes, want)
	}
	if p.N != 1<<16 || p.NQ-1 != 22 || p.K != 16 || p.LogScale != 31 || p.KeyGadget != 888 {
		t.Fatalf("N %d, top level %d, special %d, log scale %d, gadget %d; want 65536, 22, 16, 31, 888", p.N, p.NQ-1, p.K,
			p.LogScale, p.KeyGadget)
	}
}
