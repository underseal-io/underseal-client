package ckks

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand/v2"
)

// SealScores is a test hook (the client never calls it): a response frame, as ParseResponse reads it, carrying scores
// encrypted under the response secret sOut. The scores fill the first slots of each n0/2-slot period (the rest 0); c0
// has n0 coefficients and c1 n1. meta's fields go in the header, with "scale" set to scale. seed fixes c1.
func (p *Params) SealScores(sOut []int64, scores []float64, scale float64, n0, n1 int, meta map[string]any, seed uint64) ([]byte, error) {
	if n0 < 2 || n1%n0 != 0 || p.N%n1 != 0 || len(scores) > n0/2 {
		return nil, fmt.Errorf("seal: dims n0 %d n1 %d for N %d and %d scores", n0, n1, p.N, len(scores))
	}
	const M = uint64(1) << OutBits
	per := n0 / 2
	slots := make([]complex128, p.Slots)
	for i := range slots {
		if j := i % per; j < len(scores) {
			slots[i] = complex(scores[j], 0)
		}
	}
	coeffs, err := p.EncodeCoeffs(slots, scale)
	if err != nil {
		return nil, err
	}
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	c1 := make([]uint64, n1)
	for i := range c1 {
		c1[i] = rng.Uint64() & (M - 1)
	}
	a, err := p.OutOpenCoeffs(make([]uint64, n0), c1, sOut)
	if err != nil {
		return nil, err
	}
	c0 := make([]uint64, n0)
	st := p.N / n0
	for t := range c0 {
		c0[t] = uint64(coeffs[t*st]-a[t]) & (M - 1)
	}
	m := map[string]any{}
	for k, v := range meta {
		m[k] = v
	}
	m["scale"] = scale
	mj, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	head, _ := json.Marshal(map[string]any{"v": 1, "meta": json.RawMessage(mj), "arrays": []any{
		map[string]any{"dtype": "<u2", "shape": []int{n0, 3}}, map[string]any{"dtype": "<u2", "shape": []int{n1, 3}}}})
	out := binary.LittleEndian.AppendUint32(nil, uint32(len(head)))
	out = append(out, head...)
	for _, v := range [][]uint64{c0, c1} {
		for _, x := range v {
			for w := 0; w < 3; w++ {
				out = binary.LittleEndian.AppendUint16(out, uint16(x>>(16*w)))
			}
		}
	}
	return out, nil
}
