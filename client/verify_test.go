package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"underseal.dev/client/internal/pqc"
)

func hit(forms []FormHit, form string) FormHit {
	for _, f := range forms {
		if f.Form == form {
			return f
		}
	}
	return FormHit{Form: "missing " + form}
}

// TestSearchWire: the text is found in every form it may be written in, anywhere in the body (base64 at each
// alignment, a piece of a long text), and a too-short string is not searched.
func TestSearchWire(t *testing.T) {
	text := "Jane Example, card 4111 1111 1111 1111"
	rec := &WireRecord{Method: "POST", URL: "https://x/api/decisions"}
	noise := bytes.Repeat([]byte{0xA5, 0x5A, 0x17}, 400)
	u16 := utf16.Encode([]rune(text))
	le := make([]byte, 2*len(u16))
	for i, x := range u16 {
		binary.LittleEndian.PutUint16(le[2*i:], x)
	}
	for form, enc := range map[string][]byte{
		"UTF-8": []byte(text), "UTF-16LE": le,
		"base64":    []byte(base64.StdEncoding.EncodeToString([]byte("xy" + text + "z"))), // mid-run, offset 2
		"base64url": []byte(base64.URLEncoding.EncodeToString([]byte("q" + text))),
		"hex":       []byte(strings.ToUpper(hex.EncodeToString([]byte(text)))),
	} {
		body := append(append(append([]byte{4, 0, 0, 0}, "seal"...), noise...), append(enc, noise...)...)
		if h := hit(SearchWire(rec, body, text), form); !h.Found || !strings.Contains(h.Where, "ciphertext payload") {
			t.Errorf("%s: %+v", form, h)
		}
	}
	body := append([]byte{4, 0, 0, 0}, noise...)
	for _, h := range SearchWire(rec, body, text) {
		if h.Found || !h.Searched {
			t.Errorf("clean body: %+v", h)
		}
	}
	if h := hit(SearchWire(rec, body, "abc"), "UTF-8"); h.Searched {
		t.Errorf("a 3-byte string was searched: %+v", h)
	}
	long := strings.Repeat("the quick brown fox jumps over the lazy dog ", 20)
	part := append(append([]byte{4, 0, 0, 0}, noise...), long[101:101+2*pieceBytes]...)
	if hs := SearchWire(rec, part, long); hit(hs, "UTF-8").Found || !hit(hs, "any 32-byte piece").Found {
		t.Errorf("piece of a long text: %+v", hs)
	}
}

// TestVerifyLastRequest: Decide keeps the last request (body as sent, 0600, no credential, no text); Verify shows it
// field by field with the plaintext check and the honest split; the next request replaces it; --search finds what
// is in the bytes.
func TestVerifyLastRequest(t *testing.T) {
	s, c := ready(t)
	ctx := context.Background()
	text := "Customer Jane Example wrote: my card number is 4111 1111 1111 1111, please refund."
	if _, _, err := c.Decide(ctx, "", txt(text), hookQuestions); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(c.Dir, LastBodyFile))
	if err != nil || !bytes.HasSuffix(body, s.payload) {
		t.Fatal("kept body is not the body sent", err)
	}
	n := binary.LittleEndian.Uint32(body)
	if q, err := pqc.Open(body[4:4+n], s.seed); err != nil || string(q) != s.question {
		t.Fatal("kept sealed question is not the one sent", err)
	}
	wire, err := os.ReadFile(filepath.Join(c.Dir, LastSealedFile)) // the body went sealed whole
	if inner, err2 := io.ReadAll(pqc.OpenBody(bytes.NewReader(wire), s.seed)); err != nil || err2 != nil ||
		!bytes.Equal(inner, body) || s.sealedSeen == 0 || bytes.Contains(wire, s.payload[:64]) {
		t.Fatal("the wire bytes are not the body sealed", err, err2)
	}
	for _, f := range []string{LastBodyFile, LastSealedFile, LastRecordFile} {
		fi, err := os.Stat(filepath.Join(c.Dir, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
		b, _ := os.ReadFile(filepath.Join(c.Dir, f))
		if bytes.Contains(b, []byte(stubCred)) || bytes.Contains(b, []byte("4111 1111")) {
			t.Fatalf("%s keeps the credential or the text", f)
		}
	}
	v, err := c.Verify(ctx, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out := v.Text()
	t.Logf("verify:\n%s", out)
	sum := sha256.Sum256(body)
	for _, want := range []string{"POST " + s.url + "/api/decisions", "key exchange X25519MLKEM768", v.Record.Fingerprint, "[UNDERSEAL KEY]",
		"Authorization: " + credentialShown, hex.EncodeToString(sum[:]), "sealed question: HPKE " + pqc.Kem, "On the wire " + comma(len(wire)) + " bytes",
		"encrypted text: 2 CKKS ciphertexts, 1 window of 256 bytes", "as UTF-16LE", "as any 32-byte piece", "plaintext found: no",
		`Sent readable: your questions, {"questions":{"sensitive":{"instructions":"Does this text contain sensitive data?"`, "Sent encrypted: your state"} {
		if !strings.Contains(out, want) {
			t.Errorf("verify lacks %q", want)
		}
	}
	if v.Record.Demo || v.Record.Outcome != "answered" || v.Record.TLSGroup != "X25519MLKEM768" || len(v.Record.Texts) != 1 {
		t.Fatalf("record %+v", v.Record)
	}
	if v, _ := c.Verify(ctx, VerifyOptions{Search: `"layout": "hb-digit-v1"`}); !strings.Contains(v.Text(), "plaintext found: YES") {
		t.Error("a string that is in the bytes (the public layout name) was not found")
	}
	if v, _ := c.Verify(ctx, VerifyOptions{Search: "refund."}); hit(v.Search, "UTF-8").Searched {
		t.Error("a 7-byte search was searched")
	}

	// only the last request is kept
	if _, _, err := c.DecideMany(ctx, "", []any{txt("second text, a little longer"), txt("and its file")}, hookQuestions); err != nil {
		t.Fatal(err)
	}
	v, _ = c.Verify(ctx, VerifyOptions{})
	if len(v.Record.Texts) != 2 || !strings.Contains(v.Text(), "text 2 of 2") {
		t.Fatalf("second request not kept: %+v", v.Record)
	}
	os.WriteFile(filepath.Join(c.Dir, LastBodyFile), []byte("tampered"), 0o600)
	if _, err := c.Verify(ctx, VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("tampered body: %v", err)
	}
}

// TestVerifyDemo: with no request yet, Verify builds one on DemoText from the server's public plan and question key,
// exactly as Decide would (the stub opens its sealed question), and sends nothing and keeps nothing.
func TestVerifyDemo(t *testing.T) {
	s, srv, opt := setup(t)
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	c, err := Open(t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.Verify(context.Background(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out := v.Text()
	if !v.Record.Demo || !strings.Contains(out, "NOT sent") || !strings.Contains(out, "plaintext found: no") ||
		!strings.Contains(out, "throwaway demo key") || strings.Contains(out, "Authorization") {
		t.Fatalf("demo:\n%s", out)
	}
	n := binary.LittleEndian.Uint32(v.Body)
	if q, err := pqc.Open(v.Body[4:4+n], s.seed); err != nil || !strings.Contains(string(q), DemoQuestions["personal"].Instructions) {
		t.Fatal("demo sealed question", err)
	}
	if len(s.reqIDs) != 0 {
		t.Fatal("the demo was sent")
	}
	if _, err := os.Stat(filepath.Join(c.Dir, LastBodyFile)); err == nil {
		t.Fatal("the demo was kept as the last request")
	}
}
