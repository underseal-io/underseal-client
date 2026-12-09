package client

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"underseal.dev/client/internal/ckks"
	"underseal.dev/client/internal/pqc"
)

// streamSetup: the device preset, a plan on the served layout, a throwaway key, the test question key pair and n
// texts of 4 windows each.
func streamSetup(t *testing.T, n int) (*ckks.SecretKey, *Plan, *input, []byte, []byte) {
	layout := PayloadLayouts[0]
	in, err := InputFor(DevicePreset, layout)
	if err != nil {
		t.Fatal(err)
	}
	pl := &Plan{Preset: DevicePreset, Layout: layout, Input: in, InLevel: 22, InScale: 2113011712.9986672}
	p, err := ckks.Preset(DevicePreset)
	if err != nil {
		t.Fatal(err)
	}
	sk := ckks.Keygen(p, bytes.Repeat([]byte{3}, 32))
	var texts [][]byte
	for i := range n {
		texts = append(texts, []byte(strings.Repeat(string(rune('a'+i%26)), 4*256)))
	}
	enc, err := encodeInput(p, pl, texts)
	if err != nil {
		t.Fatal(err)
	}
	var pv struct {
		Seed string `json:"seed"`
		Pub  string `json:"public_key"`
	}
	readJSON(t, "../vectors/pqc.json", &pv)
	seed, _ := hex.DecodeString(pv.Seed)
	pub, _ := hex.DecodeString(pv.Pub)
	return sk, pl, enc, seed, pub
}

// TestStreamSame: the streamed body is the unstreamed one: its inner body is scoreBody(question, payload) with the
// payload EncryptInput + InputPayload make from the same randomness, its length is the Content-Length told before the
// first ciphertext, and it opens (pqc.OpenBody, as the server does) to the same bytes.
func TestStreamSame(t *testing.T) {
	sk, pl, in, seed, pub := streamSetup(t, 3)
	q := []byte("sealed question bytes")
	master := bytes.Repeat([]byte{5}, 32)
	seeds, arrs := sk.EncryptInput(ckks.RandFromSeed(master), in.encs, pl.InLevel, in.k, nil)
	want := scoreBody(q, sk.P.InputPayload(pl.Layout, len(arrs), in.wire, seeds, arrs, pl.InLevel, pl.InScale, in.k))
	st, err := sealStream(sk, pl, in, q, pub, ckks.RandFromSeed(master))
	if err != nil {
		t.Fatal(err)
	}
	wire, inner, err := st.wait()
	if err != nil || !bytes.Equal(inner, want) || len(wire) != st.n || st.n != int(pqc.SealedLen(int64(len(want)))) {
		t.Fatalf("err %v, inner same %v, wire %d bytes, told %d", err, bytes.Equal(inner, want), len(wire), st.n)
	}
	got, err := io.ReadAll(pqc.OpenBody(bytes.NewReader(wire), seed))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("opened: %v, same %v", err, bytes.Equal(got, want))
	}
	if b, err := io.ReadAll(reqBody{s: st}.open()); err != nil || !bytes.Equal(b, wire) { // a reader from the start
		t.Fatalf("re-read: %v", err)
	}
}

// TestStreamEarlyRefusal: a 402 (out of credits) or a safety 403 that arrives while the body is still
// being sent ends the request about one round trip in: the answer is final (one attempt), the encryption stops (most of the body
// is never made), and the refusal comes back long before the whole body could have been encrypted.
func TestStreamEarlyRefusal(t *testing.T) {
	for _, tc := range []struct {
		code int
		body string
	}{{402, `{"error":"Out of credits."}`}, {403, `{"error":"Refused for safety.","check":"safety","question":"q"}`}} {
		sk, pl, in, _, pub := streamSetup(t, 100) // 400 windows, 800 ciphertexts: seconds of encryption
		var n atomic.Int32
		c := tlsAPI(t, func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			io.ReadFull(r.Body, make([]byte, 4096)) // the encapsulation and the first bytes, as the server reads the question
			w.WriteHeader(tc.code)
			w.Write([]byte(tc.body))
		})
		r := ckks.NewRand()
		t0 := time.Now()
		st, err := sealStream(sk, pl, in, []byte("q"), pub, r)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = c.retryB(context.Background(), time.Minute, "POST", DecisionsPath, reqBody{s: st}, map[string]string{"X-Underseal-Req": "r1"}, "")
		answered := time.Since(t0)
		var ae *apiErr
		if !errors.As(err, &ae) || ae.Code != tc.code || n.Load() != 1 {
			t.Fatalf("%d: err %v after %d attempts", tc.code, err, n.Load())
		}
		st.stop()
		wire, _, serr := st.wait()
		took := time.Since(t0)
		if !errors.Is(serr, errStopped) || len(wire) > st.n/2 {
			t.Fatalf("%d: encryption not stopped: %v, %d of %d bytes made", tc.code, serr, len(wire), st.n)
		}
		t.Logf("%d: answered after %v, stopped after %v with %d of %d bytes made", tc.code, answered, took, len(wire), st.n)
	}
}
