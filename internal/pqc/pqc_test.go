package pqc

import (
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type vec struct {
	Seed     string `json:"seed"`
	Pub      string `json:"public_key"`
	Block    string `json:"block_json"`
	Sealed   string `json:"sealed_block"`
	Overhead int    `json:"seal_overhead"`
}

func load(t *testing.T) vec {
	b, err := os.ReadFile("../../vectors/pqc.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vec
	json.Unmarshal(b, &v)
	return v
}

func unhex(s string) []byte { b, _ := hex.DecodeString(s); return b }

// TestReferenceSeals: the reference seal of a question block in vectors/pqc.json (canonical JSON,
// client.CanonicalJSON's test checks the bytes) opens here, and ours round trip with the stated overhead.
func TestReferenceSeals(t *testing.T) {
	v := load(t)
	seed, tj := unhex(v.Seed), []byte(v.Block)
	pt, err := Open(unhex(v.Sealed), seed)
	if err != nil || string(pt) != v.Block {
		t.Fatalf("open sealed block: %v %q", err, pt)
	}
	// ours: overhead and round trip
	s, err := Seal(tj, unhex(v.Pub))
	if err != nil || len(s)-len(tj) != v.Overhead || SealOverhead != v.Overhead {
		t.Fatalf("seal: %v overhead %d want %d", err, len(s)-len(tj), v.Overhead)
	}
	if pt, _ := Open(s, seed); string(pt) != string(tj) {
		t.Fatal("round trip")
	}
	if out := os.Getenv("UNDERSEAL_PQC_OUT"); out != "" {
		b, _ := json.Marshal(map[string]string{"sealed_block": hex.EncodeToString(s)})
		os.WriteFile(out, b, 0o644)
	}
}

// TestHybridNegatives: tampering either half of enc (ML-KEM-1024 ciphertext, P-384 point) or the ciphertext fails to
// open; the cut ML-KEM-1024-only suite is refused both ways (a 1568-byte key cannot be sealed to, its seals and 64-byte
// seeds do not open).
func TestHybridNegatives(t *testing.T) {
	v := load(t)
	seed, pub := unhex(v.Seed), unhex(v.Pub)
	s, err := Seal([]byte("q"), pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{10, mlkem.CiphertextSize1024 + 60, len(s) - 1} {
		c := append([]byte(nil), s...)
		c[at] ^= 1
		if _, err := Open(c, seed); err == nil {
			t.Fatalf("tampered byte %d opened", at)
		}
	}
	if _, err := Seal([]byte("q"), pub[:mlkem.EncapsulationKeySize1024]); err == nil {
		t.Fatal("sealed to an ML-KEM-1024-only key")
	}
	ek, _ := mlkem.NewEncapsulationKey1024(pub[:mlkem.EncapsulationKeySize1024])
	old, _ := hpke.NewMLKEMPublicKey(ek)
	ct, err := hpke.Seal(old, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(Info), []byte("q"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ct, seed); err == nil {
		t.Fatal("an ML-KEM-1024-only seal opened")
	}
	if _, err := Open(s, make([]byte, 64)); err == nil {
		t.Fatal("a 64-byte (ML-KEM-1024-only) seed opened")
	}
}

// TestTLSPolicy: the groups are exactly [4588, 4589] in that order, each transport offers one alone on TLS 1.3 only;
// a classical-only server, a server with only another PQ hybrid (SecP256r1MLKEM768) and a TLS 1.2 server are
// refused; a SecP384r1MLKEM1024 one and an X25519MLKEM768-only one are accepted, and the
// tracker records the group negotiated.
func TestTLSPolicy(t *testing.T) {
	if !slices.Equal(Groups, []tls.CurveID{4588, 4589}) || Groups[0] != tls.X25519MLKEM768 || Groups[1] != tls.SecP384r1MLKEM1024 {
		t.Fatalf("groups %v", Groups)
	}
	rts := Client(nil, 0, nil).Transport.(policy).rts
	if len(rts) != 2 {
		t.Fatalf("%d transports", len(rts))
	}
	for i, rt := range rts {
		if c := rt.TLSClientConfig; c.MinVersion != tls.VersionTLS13 || !slices.Equal(c.CurvePreferences, Groups[i:i+1]) {
			t.Fatalf("transport %d: min %x curves %v", i, c.MinVersion, c.CurvePreferences)
		}
	}
	func() {
		defer func() { recover() }()
		TLSConfig(nil, tls.X25519)
		t.Fatal("TLSConfig took a classical group")
	}()
	for _, g := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.SecP256r1MLKEM768} {
		if Allowed(g) || AllowedName(g.String()) {
			t.Fatalf("%v allowed", g)
		}
	}
	for _, tc := range []struct {
		curves []tls.CurveID
		max    uint16
		group  string // "" = refused
	}{{[]tls.CurveID{tls.X25519}, 0, ""}, {[]tls.CurveID{tls.CurveP384}, 0, ""}, {[]tls.CurveID{tls.SecP256r1MLKEM768}, 0, ""},
		{[]tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}, tls.VersionTLS12, ""},
		{[]tls.CurveID{tls.X25519MLKEM768}, 0, "X25519MLKEM768"},
		{[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}, 0, "X25519MLKEM768"},
		{[]tls.CurveID{tls.SecP384r1MLKEM1024}, 0, "SecP384r1MLKEM1024"},
		{[]tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.X25519}, 0, "X25519MLKEM768"}} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
		srv.TLS = &tls.Config{CurvePreferences: tc.curves, MaxVersion: tc.max}
		srv.StartTLS()
		tr := &Tracker{}
		c := Client(tr, 10*time.Second, srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
		_, err := c.Get(srv.URL)
		srv.Close()
		g, _ := tr.Last()
		if (tc.group != "") != (err == nil) || g != tc.group {
			t.Fatalf("curves %v max %x: err %v group %q, want %q", tc.curves, tc.max, err, g, tc.group)
		}
	}
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"https://x.y/", true},
		{"http://127.0.0.1:8731/", true},
		{"http://localhost:8731/", true},
		{"http://[::1]:8731/", true},
		{"http://example.com/", false},
		{"http://10.0.0.5/", DevBuild}, // a LAN box: dev builds only
		{"http://192.168.1.20:8443/", DevBuild},
		{"ftp://127.0.0.1/", false},
	} {
		if (CheckURL(tc.url) == nil) != tc.ok {
			t.Errorf("CheckURL(%q): want ok=%v", tc.url, tc.ok)
		}
	}
	if !DevBuild {
		if _, err := Client(nil, time.Second, nil).Get("http://10.255.255.1:9/"); err == nil || !strings.Contains(err.Error(), "PQ policy") {
			t.Fatalf("plain http to a LAN host: %v", err)
		}
	}
}

// TestProxy: https goes through the environment's proxy as a CONNECT tunnel with the PQ check still end to end
// (a classical-only server behind it is refused, after both PQ hellos); plain http to loopback bypasses the proxy.
func TestProxy(t *testing.T) {
	var connects, forwards atomic.Int32
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			forwards.Add(1)
			w.WriteHeader(502)
			return
		}
		connects.Add(1)
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		w.WriteHeader(200)
		conn, buf, _ := w.(http.Hijacker).Hijack()
		go func() { io.Copy(up, buf); up.Close() }()
		io.Copy(conn, up)
		conn.Close()
	}))
	defer px.Close()
	pu, _ := url.Parse(px.URL)
	ProxyFromEnv = func(*http.Request) (*url.URL, error) { return pu, nil }
	defer func() { ProxyFromEnv = http.ProxyFromEnvironment }()
	for _, tc := range []struct {
		curves []tls.CurveID
		ok     bool
		tries  int32 // tunnels: a refused 4588 hello is followed by a 4589 one, both through the proxy
	}{{[]tls.CurveID{tls.X25519MLKEM768}, true, 1}, {[]tls.CurveID{tls.SecP384r1MLKEM1024}, true, 2}, {[]tls.CurveID{tls.X25519}, false, 2}} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
		srv.TLS = &tls.Config{CurvePreferences: tc.curves}
		srv.StartTLS()
		tr := &Tracker{}
		before := connects.Load()
		_, err := Client(tr, 10*time.Second, srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs).Get(srv.URL)
		srv.Close()
		g, _ := tr.Last()
		if connects.Load() != before+tc.tries || tc.ok != (err == nil) || (tc.ok && g != tc.curves[0].String()) {
			t.Fatalf("curves %v via proxy: connects %d, err %v, group %q", tc.curves, connects.Load()-before, err, g)
		}
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer plain.Close()
	if _, err := Client(nil, 10*time.Second, nil).Get(plain.URL); err != nil || forwards.Load() != 0 {
		t.Fatalf("plain http to loopback: err %v, proxied %d", err, forwards.Load())
	}
}

// TestHandshake1024: against a server that does SecP384r1MLKEM1024 (IANA 4589) and classical groups but not
// X25519MLKEM768, the client negotiates 4589 (its second hello), seen on both ends.
func TestHandshake1024(t *testing.T) {
	var serverGroup atomic.Uint32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{
		CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519},
		VerifyConnection: func(cs tls.ConnectionState) error { serverGroup.Store(uint32(cs.CurveID)); return nil },
	}
	srv.StartTLS()
	defer srv.Close()
	tr := &Tracker{}
	resp, err := Client(tr, 10*time.Second, srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.SecP384r1MLKEM1024 || uint16(tls.SecP384r1MLKEM1024) != 4589 {
		t.Fatalf("client side: %+v", resp.TLS)
	}
	if g, _ := tr.Last(); g != "SecP384r1MLKEM1024" || tls.CurveID(serverGroup.Load()) != tls.SecP384r1MLKEM1024 {
		t.Fatalf("tracker %q, server saw %v", g, tls.CurveID(serverGroup.Load()))
	}
}

// TestHandshake768: against a server that does X25519MLKEM768 and classical groups but not SecP384r1MLKEM1024,
// the client negotiates X25519MLKEM768 on its first hello, seen on both ends.
func TestHandshake768(t *testing.T) {
	var serverGroup atomic.Uint32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		VerifyConnection: func(cs tls.ConnectionState) error { serverGroup.Store(uint32(cs.CurveID)); return nil },
	}
	srv.StartTLS()
	defer srv.Close()
	tr := &Tracker{}
	resp, err := Client(tr, 10*time.Second, srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.X25519MLKEM768 || uint16(tls.X25519MLKEM768) != 4588 {
		t.Fatalf("client side: %+v", resp.TLS)
	}
	if g, _ := tr.Last(); g != "X25519MLKEM768" || tls.CurveID(serverGroup.Load()) != tls.X25519MLKEM768 {
		t.Fatalf("tracker %q, server saw %v", g, tls.CurveID(serverGroup.Load()))
	}
}

// TestOfferOrder: the hellos on the wire are X25519MLKEM768 alone, then (after the server's handshake_failure)
// SecP384r1MLKEM1024 alone, and nothing more: two connections, no classical group, TLS 1.3 only.
func TestOfferOrder(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var hellos []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 2 {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(10 * time.Second))
			h := make([]byte, 5)
			io.ReadFull(c, h)
			b := make([]byte, 5+(int(h[3])<<8|int(h[4])))
			copy(b, h)
			io.ReadFull(c, b[5:])
			s, _ := JA3(b)
			hellos = append(hellos, s)
			c.Write([]byte{21, 3, 3, 0, 2, 2, 40}) // fatal handshake_failure
			c.Close()
		}
	}()
	_, err = Client(nil, 10*time.Second, nil).Get(fmt.Sprintf("https://localhost:%d/", ln.Addr().(*net.TCPAddr).Port))
	<-done
	if err == nil || !strings.Contains(err.Error(), "handshake failure") || len(hellos) != 2 {
		t.Fatalf("err %v, %d hellos", err, len(hellos))
	}
	for i, want := range []string{"4588", "4589"} {
		f := strings.Split(hellos[i], ",")
		if len(f) != 5 || f[0] != "771" || f[3] != want || !PQOnly(hellos[i]) || !strings.Contains("-"+f[2]+"-", "-43-") {
			t.Fatalf("hello %d: %q, want group %s alone over TLS 1.3", i, hellos[i], want)
		}
	}
	if ln.(*net.TCPListener).SetDeadline(time.Now().Add(200 * time.Millisecond)); true {
		if c, err := ln.Accept(); err == nil {
			c.Close()
			t.Fatal("a third hello")
		}
	}
}

type countLn struct {
	net.Listener
	n atomic.Int32
}

func (l *countLn) Accept() (net.Conn, error) { l.n.Add(1); return l.Listener.Accept() }

// TestFallbackSticky: after a host refused X25519MLKEM768 once, the same client's next connection to it offers
// SecP384r1MLKEM1024 straight away (one connection, not two); a POST body is resent intact on the retry.
func TestFallbackSticky(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Write(b)
	}))
	cl := &countLn{Listener: srv.Listener}
	srv.Listener = cl
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}}
	srv.StartTLS()
	defer srv.Close()
	tr := &Tracker{}
	c := Client(tr, 10*time.Second, srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
	for i, want := range []int32{2, 3} {
		req, _ := http.NewRequest("POST", srv.URL, strings.NewReader("body"))
		req.Close = true // a fresh connection each time
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if g, _ := tr.Last(); string(b) != "body" || g != "SecP384r1MLKEM1024" || cl.n.Load() < want || cl.n.Load() > want+1 {
			t.Fatalf("request %d: body %q group %q connections %d, want %d", i, b, g, cl.n.Load(), want)
		}
	}
	// a new process told the group the host took before: one connection from its first request
	host := strings.TrimPrefix(srv.URL, "https://")
	n0 := cl.n.Load()
	c = Client(tr, 10*time.Second, srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
	Prefer(c, host, tls.SecP384r1MLKEM1024)
	if resp, err := c.Get(srv.URL); err != nil || cl.n.Load() != n0+1 {
		t.Fatalf("preferred group: %v, %d connections", err, cl.n.Load()-n0)
	} else {
		resp.Body.Close()
	}
	// a preference the host refuses: the other group is tried (wraps around), still answered
	srv2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv2.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv2.StartTLS()
	defer srv2.Close()
	c = Client(tr, 10*time.Second, srv2.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
	Prefer(c, strings.TrimPrefix(srv2.URL, "https://"), tls.SecP384r1MLKEM1024)
	if resp, err := c.Get(srv2.URL); err != nil {
		t.Fatal("refused preference:", err)
	} else if resp.Body.Close(); resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatal("refused preference: group", resp.TLS.CurveID)
	}
}

// TestIsPrivate: localhost, .internal names and private, loopback or link-local addresses stay off the public
// network; public addresses and a bare "internal" do not.
func TestIsPrivate(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST": true, "metadata.internal": true, "a.b.internal.": true, "10.1.2.3": true,
		"192.168.0.1": true, "127.0.0.1": true, "::1": true, "169.254.169.254": true, "fe80::1": true,
		"8.8.8.8": false, "2001:4860::8888": false, "internal": false, ".internal": false,
	} {
		if got := IsPrivate(host); got != want {
			t.Errorf("IsPrivate(%q) = %v, want %v", host, got, want)
		}
	}
}
