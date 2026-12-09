package client

// Verify: the user sees the last /api/decisions
// request exactly as the server opened it (inside TLS and the whole-body seal), field by field, and a search of those bytes for their text.
// Decide keeps the last request's body and a public record of it in the config dir (0600, replaced by the next
// request: only the last one). With no request yet, Verify builds a demo request on a sample text the same way and
// does not send it. The text itself is never kept: it is searched for when the request is built, and the user can
// search the kept bytes for any string (VerifyOptions.Search).

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"underseal.dev/client/internal/pqc"
)

// LastBodyFile and LastRecordFile are the last request's exact body and its public record, in the config dir (0600).
const (
	LastBodyFile   = "last-request.bin"
	LastRecordFile = "last-request.json"
	LastSealedFile = "last-request.sealed" // the same body as it crossed the wire, sealed to the server
)

// DemoText and DemoQuestions are the sample a demo request encrypts (Verify with no request kept yet): the state
// {"text": DemoText}.
const DemoText = "Underseal demo text: Jane Example, card 4111 1111 1111 1111, jane@example.com, phone +1 555 0100."

var DemoQuestions = map[string]Question{"personal": {Type: TypeNoul, Instructions: "Does this text contain personal information?"}}

// MinSearch: shorter strings are not searched for (a 3-byte string turns up by chance in 4 MB of ciphertext).
const MinSearch = 8

// pieceBytes: every piece of this size of a text is also searched for, so a leak of part of a long text is found.
const pieceBytes = 32

// WireRecord is the public record of one /api/decisions request (last-request.json): nothing secret and not the text.
type WireRecord struct {
	Demo        bool        `json:"demo,omitempty"` // built by Verify, never sent
	At          time.Time   `json:"at"`
	Method      string      `json:"method"`
	URL         string      `json:"url"`
	Headers     [][2]string `json:"headers"` // as sent; the credential's value is not kept
	TLSGroup    string      `json:"tls_group,omitempty"`
	Fingerprint string      `json:"fingerprint"` // the device key the text was encrypted under
	QuestionKey string      `json:"question_key_sha256"`
	Question    string      `json:"question"` // the question block inside the sealed question (the server reads it)
	Texts       []TextCheck `json:"texts"`    // one a text, in order: sizes and the search made when it was built
	Outcome     string      `json:"outcome"`  // "answered", the error, or "not sent (demo)"
	BodyBytes   int         `json:"body_bytes"`
	BodySHA256  string      `json:"body_sha256"`
	SealedBytes int         `json:"sealed_bytes,omitempty"`  // the body sealed (HPKE, to the server): what crossed the wire
	SealedSHA   string      `json:"sealed_sha256,omitempty"` // of last-request.sealed
}

// sealed records the sealed body that went on the wire.
func (r *WireRecord) sealed(wire []byte) {
	s := sha256.Sum256(wire)
	r.SealedBytes, r.SealedSHA = len(wire), hex.EncodeToString(s[:])
}

// TextCheck is one text's sizes and the search of the request for it (made while the text was in memory).
type TextCheck struct {
	Bytes   int       `json:"bytes"`
	Windows int       `json:"windows"` // 256-byte windows it fills (visible to the server)
	Forms   []FormHit `json:"forms"`
}

// FormHit is one encoding of a string searched for in the request.
type FormHit struct {
	Form     string `json:"form"`
	Searched bool   `json:"searched"` // false: shorter than MinSearch bytes
	Found    bool   `json:"found"`
	Where    string `json:"where,omitempty"` // the byte offset and field of the first match
}

// SearchWire looks for s in the request (header lines and body) as UTF-8, UTF-16 (LE, BE), base64 (standard, URL),
// hex, and as any of its pieceBytes-byte UTF-8 pieces.
func SearchWire(rec *WireRecord, body []byte, s string) []FormHit {
	u := []byte(s)
	u16 := utf16.Encode([]rune(s))
	le, be := make([]byte, 2*len(u16)), make([]byte, 2*len(u16))
	for i, x := range u16 {
		binary.LittleEndian.PutUint16(le[2*i:], x)
		binary.BigEndian.PutUint16(be[2*i:], x)
	}
	b64 := func(enc *base64.Encoding) [][]byte { // s anywhere inside a longer encoded run: each of the 3 alignments
		var out [][]byte
		for k := 0; k < 3 && k < len(u); k++ {
			if e := enc.EncodeToString(u[k:]); len(e) > 4 {
				out = append(out, []byte(strings.TrimRight(e[:len(e)-4], "=")))
			}
		}
		return out
	}
	forms := []struct {
		name    string
		needles [][]byte
	}{{"UTF-8", [][]byte{u}}, {"UTF-16LE", [][]byte{le}}, {"UTF-16BE", [][]byte{be}},
		{"base64", b64(base64.StdEncoding)}, {"base64url", b64(base64.URLEncoding)},
		{"hex", [][]byte{[]byte(hex.EncodeToString(u)), []byte(strings.ToUpper(hex.EncodeToString(u)))}}}
	head := []byte(headerText(rec))
	var out []FormHit
	for _, f := range forms {
		h := FormHit{Form: f.name, Searched: len(u) >= MinSearch}
		for _, n := range f.needles {
			if !h.Searched || h.Found || len(n) == 0 {
				continue
			}
			if i := bytes.Index(body, n); i >= 0 {
				h.Found, h.Where = true, where(body, i)
			} else if bytes.Contains(head, n) {
				h.Found, h.Where = true, "request headers"
			}
		}
		out = append(out, h)
	}
	if len(u) >= 2*pieceBytes {
		h := FormHit{Form: fmt.Sprintf("any %d-byte piece", pieceBytes), Searched: true}
		if i := findPiece(body, u); i >= 0 {
			h.Found, h.Where = true, where(body, i)
		} else if findPiece(head, u) >= 0 {
			h.Found, h.Where = true, "request headers"
		}
		out = append(out, h)
	}
	return out
}

// findPiece: the offset in hay of any of text's aligned pieceBytes-byte pieces (Rabin-Karp over hay), else -1. A run
// of 2*pieceBytes-1 bytes of text anywhere in hay contains an aligned piece.
func findPiece(hay, text []byte) int {
	const base = 1099511628211
	if len(hay) < pieceBytes {
		return -1
	}
	var pow uint64 = 1
	for range pieceBytes - 1 {
		pow *= base
	}
	hash := func(b []byte) uint64 {
		var h uint64
		for _, c := range b {
			h = h*base + uint64(c)
		}
		return h
	}
	pieces := map[uint64][]int{}
	for i := 0; i+pieceBytes <= len(text); i += pieceBytes {
		h := hash(text[i : i+pieceBytes])
		pieces[h] = append(pieces[h], i)
	}
	h := hash(hay[:pieceBytes])
	for i := 0; ; i++ {
		for _, j := range pieces[h] {
			if bytes.Equal(hay[i:i+pieceBytes], text[j:j+pieceBytes]) {
				return i
			}
		}
		if i+pieceBytes >= len(hay) {
			return -1
		}
		h = (h-uint64(hay[i])*pow)*base + uint64(hay[i+pieceBytes])
	}
}

// where names the body field at offset i (the body is [u32 LE n][sealed question, n B][ciphertext payload]).
func where(body []byte, i int) string {
	f := "ciphertext payload"
	if len(body) >= 4 {
		n := int(binary.LittleEndian.Uint32(body))
		switch {
		case i < 4:
			f = "sealed question length"
		case i < 4+n:
			f = "sealed question"
		}
	}
	return fmt.Sprintf("byte %d (%s)", i, f)
}

func headerText(rec *WireRecord) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", rec.Method, rec.URL)
	for _, h := range rec.Headers {
		b.WriteString(h[0] + ": " + h[1] + "\n")
	}
	return b.String()
}

// credentialShown is what the record keeps for the Authorization header (the credential stays in the keystore).
const credentialShown = "Bearer <your sign-in credential: not kept, not shown>"

// wireRecord is the record of a request built from these parts (c.mu held); texts are searched for here and dropped.
func (c *Client) wireRecord(url string, hdr map[string]string, cred string, fp, qkSHA string, template []byte,
	texts [][]byte, scans []int, body []byte) *WireRecord {
	rec := &WireRecord{At: time.Now().UTC(), Method: "POST", URL: url, Fingerprint: fp, QuestionKey: qkSHA,
		Question: string(template), BodyBytes: len(body)}
	for _, k := range []string{"Content-Type", "X-Underseal-Req"} {
		rec.Headers = append(rec.Headers, [2]string{k, hdr[k]})
	}
	if cred != "" {
		rec.Headers = append(rec.Headers, [2]string{"Authorization", credentialShown})
	}
	rec.Headers = append(rec.Headers, [2]string{"User-Agent", "underseal-client/" + Version})
	sum := sha256.Sum256(body)
	rec.BodySHA256 = hex.EncodeToString(sum[:])
	for i, t := range texts {
		rec.Texts = append(rec.Texts, TextCheck{Bytes: len(t), Windows: scans[i], Forms: SearchWire(rec, body, string(t))})
	}
	return rec
}

// keepLast writes the last request (body + record) to the config dir, 0600, replacing the previous one. Best effort:
// a failure here never fails the request.
func (c *Client) keepLast(rec *WireRecord, body, wire []byte) {
	rj, _ := json.MarshalIndent(rec, "", " ")
	for name, b := range map[string][]byte{LastBodyFile: body, LastSealedFile: wire, LastRecordFile: rj} {
		tmp := filepath.Join(c.Dir, "."+name+".tmp")
		os.Remove(tmp)
		if os.WriteFile(tmp, b, 0o600) != nil || os.Chmod(tmp, 0o600) != nil || os.Rename(tmp, filepath.Join(c.Dir, name)) != nil {
			os.Remove(tmp)
		}
	}
}

// VerifyOptions: Search is a string to look for in the request's bytes (the user's own check).
type VerifyOptions struct {
	Search string
}

// Verification is what Verify shows: the request's record and exact body, and the user's own search.
type Verification struct {
	Record *WireRecord `json:"record"`
	Body   []byte      `json:"-"`
	Search []FormHit   `json:"search,omitempty"`
	Image  string      `json:"image,omitempty"` // the device key's image, when it is the key the request used
}

// Verify returns the last request kept (or, with none, a demo request built on DemoText and not sent).
func (c *Client) Verify(ctx context.Context, o VerifyOptions) (*Verification, error) {
	v := &Verification{}
	rb, err1 := os.ReadFile(filepath.Join(c.Dir, LastRecordFile))
	body, err2 := os.ReadFile(filepath.Join(c.Dir, LastBodyFile))
	switch {
	case err1 == nil && err2 == nil:
		v.Record, v.Body = &WireRecord{}, body
		if err := json.Unmarshal(rb, v.Record); err != nil {
			return nil, fmt.Errorf("%s: %w", LastRecordFile, err)
		}
		if s := sha256.Sum256(body); hex.EncodeToString(s[:]) != v.Record.BodySHA256 {
			return nil, fmt.Errorf("%s does not match its record (changed after it was sent)", LastBodyFile)
		}
	case errors.Is(err1, fs.ErrNotExist) || errors.Is(err2, fs.ErrNotExist):
		rec, b, err := c.demo(ctx)
		if err != nil {
			return nil, fmt.Errorf("no request sent yet, and the demo request could not be built: %w", err)
		}
		v.Record, v.Body = rec, b
	default:
		return nil, errors.Join(err1, err2)
	}
	if o.Search != "" {
		v.Search = SearchWire(v.Record, v.Body, o.Search)
	}
	if st := c.Status(); st.Fingerprint != "" && st.Fingerprint == v.Record.Fingerprint {
		v.Image = st.Image
	}
	return v, nil
}

// demo builds a request on DemoText exactly as Decide would (this device's key, else a throwaway one; the server's
// public plan and pinned question key) and does not send it.
func (c *Client) demo(ctx context.Context) (*WireRecord, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	sk, fp, _, err := c.loadKey()
	fpText := ""
	if err == nil {
		fpText = fp.Text
	} else {
		master := make([]byte, 32)
		rand.Read(master)
		if sk, _, err = deviceKey(master); err != nil {
			return nil, nil, err
		}
		fpText = "a throwaway demo key (this device is not set up)"
	}
	defer sk.Wipe()
	qk, err := c.fetchQuestionKey(ctx)
	if err != nil {
		return nil, nil, err
	}
	c.save(fPins)
	p, err := c.plan(ctx)
	if err != nil {
		return nil, nil, err
	}
	dq, err := checkQuestions(DemoQuestions)
	if err != nil {
		return nil, nil, err
	}
	tpl := questionBlock("", dq)
	sealed, err := pqc.Seal(tpl, qk)
	if err != nil {
		return nil, nil, err
	}
	st, _, err := stateBytes(map[string]string{"text": DemoText})
	if err != nil {
		return nil, nil, err
	}
	texts := [][]byte{st}
	pay, scans, err := c.encrypt(sk, p, texts)
	if err != nil {
		return nil, nil, err
	}
	body := scoreBody(sealed, pay)
	h := scoreHeaders()
	qs := sha256.Sum256(qk)
	rec := c.wireRecord(strings.TrimRight(c.cfg.APIURL, "/")+DecisionsPath, h, "", fpText, hex.EncodeToString(qs[:]), tpl, texts, scans, body)
	rec.Demo, rec.Outcome = true, "not sent (demo)"
	wire, _, err := pqc.SealBody(qk, body) // as a real request would go
	if err != nil {
		return nil, nil, err
	}
	rec.sealed(wire)
	return rec, body, nil
}

// Text renders a verification for a terminal or a chat.
func (v *Verification) Text() string {
	r, body := v.Record, v.Body
	var b strings.Builder
	if r.Demo {
		b.WriteString("No request sent yet. This is a demo request on a sample text, built exactly as a real one and NOT sent:\n")
		fmt.Fprintf(&b, "  sample text: %q\n\n", DemoText)
	} else {
		fmt.Fprintf(&b, "Your last request, byte for byte as the Underseal server opened it (%s; %s).\n\n", r.At.Format(time.RFC3339), r.Outcome)
	}
	fmt.Fprintf(&b, "Endpoint   %s %s\n", r.Method, r.URL)
	if r.TLSGroup != "" {
		fmt.Fprintf(&b, "Transport  TLS 1.3, key exchange %s (post-quantum hybrid; the client refuses anything else)\n", r.TLSGroup)
	} else {
		fmt.Fprintf(&b, "Transport  TLS 1.3, key exchange %s (post-quantum hybrids; the client refuses anything else)\n", pqc.GroupNames)
	}
	fmt.Fprintf(&b, "Your key   %s\n", r.Fingerprint)
	if v.Image != "" {
		b.WriteString(v.Image + "\n")
	}
	b.WriteString("Headers\n")
	for _, h := range r.Headers {
		fmt.Fprintf(&b, "  %s: %s\n", h[0], h[1])
	}
	if r.SealedBytes > 0 {
		fmt.Fprintf(&b, "On the wire %s bytes, sha256 %s: the body below sealed whole to the Underseal server\n"+
			"           (HPKE %s / HKDF-SHA384 / AES-256-GCM; %s)\n",
			comma(r.SealedBytes), r.SealedSHA, pqc.Kem, LastSealedFile)
	}
	fmt.Fprintf(&b, "Body       %s bytes, sha256 %s\n", comma(len(body)), r.BodySHA256)
	if len(body) >= 4 {
		n := int(binary.LittleEndian.Uint32(body))
		row := func(from, to int, what string) {
			fmt.Fprintf(&b, "  bytes %-17s %12s B  %s\n", fmt.Sprintf("%d-%d", from, to-1), comma(to-from), what)
		}
		row(0, 4, fmt.Sprintf("length of the sealed question (%s)", comma(n)))
		if 4+n <= len(body) {
			row(4, 4+n, "sealed question: HPKE "+pqc.Kem+" / HKDF-SHA384 / AES-256-GCM")
			fmt.Fprintf(&b, "  %33s head %s\n", "", headHex(body[4:4+n]))
			pay := body[4+n:]
			if len(pay) >= 4 {
				hl := int(binary.LittleEndian.Uint32(pay))
				if 4+hl <= len(pay) {
					var meta struct {
						Meta struct {
							K      int    `json:"k"`
							Layout string `json:"layout"`
							Cts    []any  `json:"cts"`
						} `json:"meta"`
					}
					json.Unmarshal(pay[4:4+hl], &meta)
					off := 4 + n
					row(off, off+4+hl, "ciphertext header (public: layout, windows, per-ciphertext seed/level/scale)")
					hdr := string(pay[4 : 4+hl])
					if len(hdr) > 400 {
						hdr = hdr[:400] + fmt.Sprintf("... (%s bytes; all of it with --save)", comma(hl))
					}
					fmt.Fprintf(&b, "  %33s %s\n", "", hdr)
					ct := pay[4+hl:]
					row(off+4+hl, len(body), "encrypted text: "+plural(len(meta.Meta.Cts), "CKKS ciphertext")+", "+plural(meta.Meta.K/ctsPerWindow(meta.Meta.Layout), "window")+" of 256 bytes") // k counts ciphertexts
					sum := sha256.Sum256(ct)
					fmt.Fprintf(&b, "  %33s head (hex)    %s\n", "", headHex(ct))
					fmt.Fprintf(&b, "  %33s head (base64) %s\n", "", base64.StdEncoding.EncodeToString(ct[:min(48, len(ct))]))
					fmt.Fprintf(&b, "  %33s sha256        %s\n", "", hex.EncodeToString(sum[:]))
				}
			}
		}
	}

	b.WriteString("\nPlaintext check: ")
	if r.Demo {
		b.WriteString("the sample text, searched for in every byte above\n")
	} else {
		b.WriteString("your text, searched for in every byte above when the request was built (the text itself is not kept)\n")
	}
	found := false
	for i, t := range r.Texts {
		label := "your text"
		if len(r.Texts) > 1 {
			label = fmt.Sprintf("text %d of %d", i+1, len(r.Texts))
		}
		fmt.Fprintf(&b, "  %s (%s bytes encoded as JSON, %s)\n", label, comma(t.Bytes), plural(t.Windows, "window"))
		found = formLines(&b, t.Forms) || found
	}
	if v.Search != nil {
		b.WriteString("  your search string\n")
		found = formLines(&b, v.Search) || found
	}
	if found {
		b.WriteString("plaintext found: YES (see above)\n")
	} else {
		b.WriteString("plaintext found: no\n")
	}

	fmt.Fprintf(&b, "\nSent readable: your questions, %s. They are sealed so only the Underseal server can open them, and the server reads them.\n", r.Question)
	b.WriteString("Sent encrypted: your state (your text, as its bare UTF-8 bytes). Only the key on this device can decrypt it or the answer; the server computes on it without reading it.\n")
	b.WriteString("Also visible to the server: the sizes above (each text's length, in 256-byte windows) and the time of the request.\n")
	b.WriteString("\nSave the raw body to inspect it with other tools: underseal verify --save request.bin\n")
	b.WriteString("Search it for any text yourself: underseal verify --search \"words from your text\"\n")
	return b.String()
}

func formLines(b *strings.Builder, forms []FormHit) bool {
	found := false
	for _, f := range forms {
		switch {
		case !f.Searched:
			fmt.Fprintf(b, "    as %-18s not searched (under %d bytes: too short to tell from chance)\n", f.Form, MinSearch)
		case f.Found:
			fmt.Fprintf(b, "    as %-18s FOUND at %s\n", f.Form, f.Where)
			found = true
		default:
			fmt.Fprintf(b, "    as %-18s not found\n", f.Form)
		}
	}
	return found
}

func headHex(b []byte) string {
	h := hex.EncodeToString(b[:min(32, len(b))])
	var s strings.Builder
	for i := 0; i < len(h); i += 4 {
		if i > 0 {
			s.WriteByte(' ')
		}
		s.WriteString(h[i:min(i+4, len(h))])
	}
	return s.String() + " ..."
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return comma(n) + " " + what + "s"
}

func comma(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// scoreBody is the /api/decisions body: [u32 LE len(sealed)][sealed question][ciphertext payload].
func scoreBody(sealed, pay []byte) []byte {
	body := binary.LittleEndian.AppendUint32(make([]byte, 0, 4+len(sealed)+len(pay)), uint32(len(sealed)))
	return append(append(body, sealed...), pay...)
}

// openAnswer opens a /api/decisions answer sealed back to this request; an unsealed 200 is refused.
func openAnswer(sl *pqc.Sealer, hdr http.Header, out []byte) ([]byte, error) {
	if hdr.Get("Content-Type") != pqc.SealedType {
		return nil, fmt.Errorf("the answer came unsealed (Content-Type %q); refused", hdr.Get("Content-Type"))
	}
	return io.ReadAll(sl.Answer(bytes.NewReader(out)))
}

// scoreHeaders are a /api/decisions request's headers, a fresh request id each.
func scoreHeaders() map[string]string {
	rid := make([]byte, 16)
	rand.Read(rid)
	return map[string]string{"Content-Type": pqc.SealedType, "X-Underseal-Req": hex.EncodeToString(rid)}
}
