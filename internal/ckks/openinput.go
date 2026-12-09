package ckks

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
)

// OpenInput decrypts an input payload (what Payload wrote, the bytes sent to the server) with this device's secret
// key: each ciphertext's slot values (real parts), in wire order. It reads only the payload bytes (c0 as sent, a
// re-expanded from each seed). Two primes are enough: |m + e| is near the scale (2^31), and q0 q1 > 2^61. The client's parity check
// (`underseal check --plaintext`): its plaintext, encrypted and opened here, comes back as the text's bytes.
func (sk *SecretKey) OpenInput(payload []byte, subsetK int) ([][]float64, error) {
	p := sk.P
	meta, arrs, err := FramesLoad(payload)
	if err != nil {
		return nil, err
	}
	var m struct {
		Cts []struct {
			Seed  string  `json:"seed"`
			Level int     `json:"level"`
			Scale float64 `json:"scale"`
		} `json:"cts"`
	}
	if err := json.Unmarshal(meta, &m); err != nil {
		return nil, err
	}
	if len(m.Cts) != len(arrs) {
		return nil, fmt.Errorf("open input: %d ciphertexts, %d arrays", len(m.Cts), len(arrs))
	}
	step, n := 1<<subsetK, p.N>>subsetK
	q0, q1 := new(big.Int).SetUint64(p.Primes[0]), new(big.Int).SetUint64(p.Primes[1])
	q01 := new(big.Int).Mul(q0, q1)
	half := new(big.Int).Rsh(q01, 1)
	inv := new(big.Int).ModInverse(q0, q1)
	out := make([][]float64, len(m.Cts))
	for i, c := range m.Cts {
		seed, err := hex.DecodeString(c.Seed)
		if err != nil || c.Level < 1 {
			return nil, fmt.Errorf("open input: ciphertext %d: seed or level", i)
		}
		pids := p.LevelPids(c.Level)
		rows, err := UnpackRows(arrs[i].Data, p.PrimeBits(pids), n)
		if err != nil {
			return nil, err
		}
		a := p.ExpandUniform(seed, DomCtA, 0, []int{0, 1})
		var res [2][]uint64
		for x := 0; x < 2; x++ {
			t, s := p.tab(x), sk.ntt(x)
			as := make([]uint64, p.N)
			for j := range as {
				as[j] = t.mulB(a[x][j], s[j])
			}
			t.inverse(as)
			res[x] = make([]uint64, n)
			for j := range res[x] {
				res[x][j] = (rows[x][j] + as[j*step]) % t.q // c0 + a s = m + e
			}
		}
		coef := make([]float64, p.N)
		for j := 0; j < n; j++ {
			v0, v1 := new(big.Int).SetUint64(res[0][j]), new(big.Int).SetUint64(res[1][j])
			d := new(big.Int).Sub(v1, v0)
			d.Mul(d, inv).Mod(d, q1)
			v := d.Mul(d, q0).Add(d, v0)
			if v.Cmp(half) > 0 {
				v.Sub(v, q01)
			}
			f, _ := new(big.Float).SetInt(v).Float64()
			coef[j*step] = f
		}
		z := p.DecodeCoeffs(coef, c.Scale)
		out[i] = make([]float64, len(z))
		for j, v := range z {
			out[i][j] = real(v)
		}
	}
	return out, nil
}
