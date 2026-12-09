package pqc

// The sealed body (inner layer, end to end beyond TLS). The client seals the whole POST /api/decisions body to the
// server's question key with the question's own suite (HPKE base mode, MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM)
// and the server seals its answer back; anything in between relays bytes it cannot open. Only the
// routing and account fields stay outside (Authorization, X-Underseal-Req, Content-Length).
//
// Request (Content-Type application/underseal-sealed): enc (1665 bytes) then frames. One HPKE context (info
// BodyInfo) seals the body in BodyChunk-byte chunks, RFC 9180 §5.2's multi-message mode (the sequence number in the
// nonce orders them); a frame is [u32 LE len(ct) | LastFlag][ct], the last-chunk bit also the chunk's AAD (one
// byte, 1 on the last chunk), so a stream cut short or reordered fails to open. Every chunk but the last is exactly
// BodyChunk bytes, so SealedLen/OpenedLen map the inner length to Content-Length and back.
//
// Response (200, same Content-Type): a 32-byte response nonce then frames under the response key, as RFC 9458 §4.4
// (Oblivious HTTP) derives it: secret = Export(ResponseLabel, 32), prk = HKDF-Extract(enc || nonce, secret), key =
// Expand(prk, "key", 32), iv = Expand(prk, "nonce", 12); chunk i is AES-256-GCM with nonce iv XOR i (the chunking
// of draft-ietf-ohai-chunked-ohttp). A fresh response nonce per answer: a retried request never reuses a GCM nonce.
// Errors (any other status) are plain JSON: they carry no customer data.
//
// The client seals the request and opens the answer (SealBody, Sealer.Answer); OpenBody and Reply are the server's
// side (used by the tests' stub).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	BodyInfo      = "underseal/v1 body"                  // the request context's HPKE info
	ResponseLabel = "underseal/v1 response"              // the exporter label of the response secret
	SealedType    = "application/underseal-sealed"       // Content-Type of a sealed request or answer
	BodyChunk     = 64 << 10                             // plaintext bytes a chunk (all but the last exactly)
	EncBytes      = mlkem.CiphertextSize1024 + p384Point // the encapsulation: ct_PQ || ct_T = 1665
	FrameOver     = 4 + 16                               // a frame's length word + GCM tag
	LastFlag      = 1 << 31                              // the length word's last-chunk bit
	RespNonce     = 32                                   // max(Nn, Nk), RFC 9458 §4.4
)

// ErrSealed is a sealed body or answer that does not open: tampered, cut short, or not sealed to this key.
var ErrSealed = errors.New("sealed body does not open (tampered, cut short, or sealed to another key)")

// SealedLen is the sealed length of an n-byte body (n >= 1).
func SealedLen(n int64) int64 {
	if n <= 0 {
		return 0
	}
	return EncBytes + n + (n+BodyChunk-1)/BodyChunk*FrameOver
}

// chunkAEAD seals or opens the chunks of one direction in order.
type chunkAEAD interface {
	seal(last bool, pt []byte) ([]byte, error)
	open(last bool, ct []byte) ([]byte, error)
}

func aad(last bool) []byte {
	if last {
		return []byte{1}
	}
	return []byte{0}
}

type hpkeSender struct{ s *hpke.Sender }

func (h hpkeSender) seal(last bool, pt []byte) ([]byte, error) { return h.s.Seal(aad(last), pt) }
func (hpkeSender) open(bool, []byte) ([]byte, error)           { return nil, errors.New("sender") }

type hpkeRecipient struct{ r *hpke.Recipient }

func (hpkeRecipient) seal(bool, []byte) ([]byte, error)           { return nil, errors.New("recipient") }
func (h hpkeRecipient) open(last bool, ct []byte) ([]byte, error) { return h.r.Open(aad(last), ct) }

// gcmSeq is the response direction: AES-256-GCM, nonce iv XOR the chunk's index.
type gcmSeq struct {
	g   cipher.AEAD
	iv  [12]byte
	seq uint64
}

func (g *gcmSeq) nonce() []byte {
	n := g.iv
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], g.seq)
	for i := range s {
		n[4+i] ^= s[i]
	}
	g.seq++
	return n[:]
}

func (g *gcmSeq) seal(last bool, pt []byte) ([]byte, error) {
	return g.g.Seal(nil, g.nonce(), pt, aad(last)), nil
}
func (g *gcmSeq) open(last bool, ct []byte) ([]byte, error) {
	return g.g.Open(nil, g.nonce(), ct, aad(last))
}

// responseKey is RFC 9458 §4.4's derivation from the context's exporter.
func responseKey(export func(string, int) ([]byte, error), enc, nonce []byte) (*gcmSeq, error) {
	secret, err := export(ResponseLabel, 32)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha512.New384, secret, append(append([]byte{}, enc...), nonce...))
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Expand(sha512.New384, prk, "key", 32)
	if err != nil {
		return nil, err
	}
	iv, err := hkdf.Expand(sha512.New384, prk, "nonce", 12)
	if err != nil {
		return nil, err
	}
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	out := &gcmSeq{g: g}
	copy(out.iv[:], iv)
	return out, nil
}

// frameWriter seals what is written in BodyChunk chunks; Close writes the last chunk. head goes first.
type frameWriter struct {
	w    io.Writer
	a    chunkAEAD
	head []byte
	buf  []byte
	err  error
	done bool
}

func (f *frameWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 && f.err == nil {
		if len(f.buf) == BodyChunk { // a full chunk goes once more follows (the last one is flagged at Close)
			f.flush(false)
		}
		take := min(BodyChunk-len(f.buf), len(p))
		f.buf, p = append(f.buf, p[:take]...), p[take:]
	}
	if f.err != nil {
		return 0, f.err
	}
	return n, nil
}

func (f *frameWriter) flush(last bool) {
	ct, err := f.a.seal(last, f.buf)
	if err != nil {
		f.err = err
		return
	}
	w := binary.LittleEndian.AppendUint32(f.head, uint32(len(ct))|map[bool]uint32{true: LastFlag}[last])
	f.head = nil
	if _, err := f.w.Write(append(w, ct...)); err != nil {
		f.err = err
	}
	f.buf = f.buf[:0]
}

// Close seals the last chunk (empty when nothing was written).
func (f *frameWriter) Close() error {
	if !f.done && f.err == nil {
		f.done = true
		f.flush(true)
	}
	return f.err
}

// frameReader opens frames; init (once, before the first frame) reads what precedes them.
type frameReader struct {
	r    io.Reader
	a    chunkAEAD
	init func() error
	pt   []byte
	ct   []byte
	done bool
	err  error
}

func (f *frameReader) Read(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	if f.init != nil {
		init := f.init
		f.init = nil
		if f.err = init(); f.err != nil {
			return 0, f.err
		}
	}
	for len(f.pt) == 0 {
		if f.done {
			return 0, io.EOF
		}
		if f.err = f.frame(); f.err != nil {
			return 0, f.err
		}
	}
	n := copy(p, f.pt)
	f.pt = f.pt[n:]
	return n, nil
}

func (f *frameReader) frame() error {
	var w [4]byte
	if _, err := io.ReadFull(f.r, w[:]); err != nil {
		return eof(err)
	}
	l := binary.LittleEndian.Uint32(w[:])
	last, l := l&LastFlag != 0, l&^LastFlag
	if l < 16 || l > BodyChunk+16 || !last && l != BodyChunk+16 {
		return ErrSealed
	}
	if cap(f.ct) < int(l) {
		f.ct = make([]byte, BodyChunk+16)
	}
	ct := f.ct[:l]
	if _, err := io.ReadFull(f.r, ct); err != nil {
		return eof(err)
	}
	pt, err := f.a.open(last, ct)
	if err != nil {
		return ErrSealed
	}
	f.pt, f.done = pt, last
	return nil
}

// eof: a stream that ends inside or before a frame was cut short (the caller's own read errors pass as they are).
func eof(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return fmt.Errorf("%w: %w", ErrSealed, io.ErrUnexpectedEOF)
	}
	return err
}

// BodyReader opens a sealed request as it streams in; Reply seals the answer to the same client.
type BodyReader struct {
	frameReader
	enc []byte
	rcp *hpke.Recipient
}

// OpenBody opens the sealed body r with the question key's 32-byte seed (the server's side; tests).
func OpenBody(r io.Reader, seed []byte) *BodyReader {
	b := &BodyReader{frameReader: frameReader{r: r}}
	b.init = func() error {
		k, err := hpke.MLKEM1024P384().NewPrivateKey(seed)
		if err != nil {
			return err
		}
		b.enc = make([]byte, EncBytes)
		if _, err := io.ReadFull(r, b.enc); err != nil {
			return eof(err)
		}
		rcp, err := hpke.NewRecipient(b.enc, k, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(BodyInfo))
		if err != nil {
			return ErrSealed
		}
		b.rcp, b.a = rcp, hpkeRecipient{rcp}
		return nil
	}
	return b
}

// Reply is a writer that seals the answer to w (the response nonce, then frames); Close ends it.
func (b *BodyReader) Reply(w io.Writer) (io.WriteCloser, error) {
	if b.rcp == nil {
		return nil, errors.New("reply before the sealed body opened")
	}
	nonce := make([]byte, RespNonce)
	rand.Read(nonce)
	g, err := responseKey(b.rcp.Export, b.enc, nonce)
	if err != nil {
		return nil, err
	}
	return &frameWriter{w: w, a: g, head: nonce}, nil
}

// Sealer is the client side of one sealed exchange: Body seals the request, Answer opens the reply.
type Sealer struct {
	enc []byte
	snd *hpke.Sender
}

// SealBody seals body to the 1665-byte question key pub -> the sealed request and its Sealer.
func SealBody(pub, body []byte) ([]byte, *Sealer, error) {
	out := &byteSink{b: make([]byte, 0, SealedLen(int64(len(body))))}
	w, s, err := SealTo(pub, out)
	if err != nil {
		return nil, nil, err
	}
	w.Write(body)
	if err := w.Close(); err != nil {
		return nil, nil, err
	}
	return out.b, s, nil
}

// SealTo is SealBody streamed: the encapsulation goes to out now, then what is written to the returned writer goes
// sealed in BodyChunk chunks; Close seals the last one. The sealed length is SealedLen of what is written.
func SealTo(pub []byte, out io.Writer) (io.WriteCloser, *Sealer, error) {
	if len(pub) != QuestionKeyBytes {
		return nil, nil, fmt.Errorf("question key is %d bytes, %s is %d", len(pub), Kem, QuestionKeyBytes)
	}
	pk, err := hpke.MLKEM1024P384().NewPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	enc, snd, err := hpke.NewSender(pk, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(BodyInfo))
	if err != nil {
		return nil, nil, err
	}
	if _, err := out.Write(enc); err != nil {
		return nil, nil, err
	}
	return &frameWriter{w: out, a: hpkeSender{snd}}, &Sealer{enc: enc, snd: snd}, nil
}

type byteSink struct{ b []byte }

func (s *byteSink) Write(p []byte) (int, error) { s.b = append(s.b, p...); return len(p), nil }

// Answer opens a sealed reply as it streams from r.
func (s *Sealer) Answer(r io.Reader) io.Reader {
	f := &frameReader{r: r}
	f.init = func() error {
		nonce := make([]byte, RespNonce)
		if _, err := io.ReadFull(r, nonce); err != nil {
			return eof(err)
		}
		g, err := responseKey(s.snd.Export, s.enc, nonce)
		if err != nil {
			return err
		}
		f.a = g
		return nil
	}
	return &strict{f: f, r: r}
}

// strict: after the last chunk the stream must end (no bytes appended past the sealed answer).
type strict struct {
	f *frameReader
	r io.Reader
}

func (s *strict) Read(p []byte) (int, error) {
	n, err := s.f.Read(p)
	if err == io.EOF {
		var one [1]byte
		if m, _ := s.r.Read(one[:]); m > 0 {
			return n, ErrSealed
		}
	}
	return n, err
}
