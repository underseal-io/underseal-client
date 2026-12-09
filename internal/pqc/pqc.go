// Package pqc is the post-quantum policy: the plaintext question is sealed with HPKE (RFC 9180
// base mode, info "underseal/v1 question") to the server's question key with the hybrid KEM MLKEM1024-P384 (0x0051,
// draft-ietf-hpke-pq-05: breaking ML-KEM alone, or P-384 alone, does not open it) / HKDF-SHA384 / AES-256-GCM,
// and every HTTPS connection negotiates TLS 1.3 with a post-quantum hybrid group only (Groups, draft-ietf-tls-ecdhe-mlkem),
// tried in order: X25519MLKEM768 (ML-KEM-768 + X25519, IANA 4588) first, then SecP384r1MLKEM1024 (ML-KEM-1024 + P-384, IANA 4589) when the server refuses the first
// handshake. Never a classical group, never TLS below 1.3.
// Plain HTTP is
// allowed only to loopback (any private host in a dev build: DevBuild).
package pqc

import (
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	Info             = "underseal/v1 question"
	Kem              = "MLKEM1024-P384"                           // GET /api/question_key "kem"
	p384Point        = 97                                         // uncompressed P-384 point
	QuestionKeyBytes = mlkem.EncapsulationKeySize1024 + p384Point // ek_PQ || ek_T = 1665
	SealOverhead     = mlkem.CiphertextSize1024 + p384Point + 16  // enc (ct_PQ || ct_T) + GCM tag = 1681
)

// Groups are the TLS key exchange groups, in preference order: both post-quantum hybrids, nothing classical. Each
// hello offers one of them alone, in this order (Go's crypto/tls sends its own fixed order, X25519MLKEM768 first,
// whatever CurvePreferences says). X25519MLKEM768 first.
var Groups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024} // 4588 = 0x11EC, 4589 = 0x11ED

// GroupNames is Groups as text (status, verify).
const GroupNames = "SecP384r1MLKEM1024 or X25519MLKEM768"

// Allowed: g is one of Groups.
func Allowed(g tls.CurveID) bool { return slices.Contains(Groups, g) }

// AllowedName: name is one of Groups by name (as CurveID.String and the tracker write it).
func AllowedName(name string) bool {
	return slices.ContainsFunc(Groups, func(g tls.CurveID) bool { return g.String() == name })
}

// Seal: enc || ciphertext, a fresh encapsulation per call.
func Seal(plaintext, questionKey []byte) ([]byte, error) {
	if len(questionKey) != QuestionKeyBytes {
		return nil, fmt.Errorf("question key is %d bytes, %s is %d", len(questionKey), Kem, QuestionKeyBytes)
	}
	pk, err := hpke.MLKEM1024P384().NewPublicKey(questionKey)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(Info), plaintext)
}

// Open opens a sealed question with the 32-byte seed (server side; the client uses it only in tests).
func Open(sealed, seed []byte) ([]byte, error) {
	k, err := hpke.MLKEM1024P384().NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	return hpke.Open(k, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(Info), sealed)
}

// Tracker records the TLS group of every connection (status shows the last one).
type Tracker struct {
	mu   sync.Mutex
	last string
	at   time.Time
}

func (t *Tracker) Last() (string, time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last, t.at
}

func (t *Tracker) set(g string) {
	t.mu.Lock()
	t.last, t.at = g, time.Now().UTC()
	t.mu.Unlock()
}

// TLSConfig offers group g alone (one of Groups) on TLS 1.3 and refuses a handshake that negotiated anything but one
// of Groups; the tracker records the group negotiated.
func TLSConfig(tr *Tracker, g tls.CurveID) *tls.Config {
	if !Allowed(g) {
		panic(fmt.Sprintf("pqc: %v is not one of Groups", g))
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{g},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || !Allowed(cs.CurveID) {
				return fmt.Errorf("PQ TLS: negotiated %v / %v, want TLS 1.3 + %s; refusing the connection", cs.Version, cs.CurveID, GroupNames)
			}
			if tr != nil {
				tr.set(cs.CurveID.String())
			}
			return nil
		},
	}
}

// DevBuild is true in a developer build (go build -tags dev): plain HTTP and a custom root CA may then reach any
// private host (RFC 1918 / ULA / link-local). A release build allows them
// only to loopback, so a hostile network or config cannot downgrade the customer's connection.
const DevBuild = devBuild

// IsLoopback is true for localhost and loopback addresses (no DNS lookup: a name that resolves to 127.0.0.1 is not
// trusted).
func IsLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// PlainOK is true when plain HTTP (or a custom root CA) to host is allowed: loopback, or any private host in a dev
// build.
func PlainOK(host string) bool {
	return IsLoopback(host) || (DevBuild && IsPrivate(host))
}

// IsPrivate: true when plain HTTP to host stays off the public network (dev builds only): localhost, a name under
// the private-use .internal top-level domain, or a name or address that is all private, loopback or link-local.
func IsPrivate(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || (strings.HasSuffix(h, ".internal") && len(h) > len(".internal")) {
		return true
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := net.LookupIP(host)
		if err != nil {
			return false
		}
		ips = addrs
	}
	for _, ip := range ips {
		if !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			return false
		}
	}
	return len(ips) > 0
}

// ProxyFromEnv: the environment's proxy (HTTPS_PROXY, NO_PROXY; a test replaces it).
var ProxyFromEnv = http.ProxyFromEnvironment

// proxy: https goes through the environment's proxy as a CONNECT tunnel, so TLS stays end to end with the API
// and VerifyConnection still refuses anything but TLS 1.3 + one of Groups (a TLS-terminating proxy fails that
// check, or the certificate check, and is refused). Plain http (loopback, or a private host in a dev build) never
// goes through a proxy: it would leave this computer in the clear.
func proxy(r *http.Request) (*url.URL, error) {
	if r.URL.Scheme != "https" {
		return nil, nil
	}
	return ProxyFromEnv(r)
}

// Client is an http.Client under this policy (roots: nil = system; tests pass their own): https through one transport
// per group of Groups, tried in order; http only to a private host.
func Client(tr *Tracker, timeout time.Duration, roots *x509.CertPool) *http.Client {
	p := policy{tr: tr, host: &sync.Map{}}
	for _, g := range Groups {
		cfg := TLSConfig(tr, g)
		cfg.RootCAs = roots // nil: the system roots
		p.rts = append(p.rts, &http.Transport{
			TLSClientConfig:   cfg,
			ForceAttemptHTTP2: true,
			Proxy:             proxy,
			DialContext:       (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
		})
	}
	return &http.Client{Timeout: timeout, Transport: p}
}

// policy: rts[i] offers Groups[i] alone. host remembers, per host:port, the first group the server took, so only the
// first connection of a run to a host that refuses the first group pays the refused handshake (one round trip).
type policy struct {
	rts  []*http.Transport
	tr   *Tracker
	host *sync.Map
}

// Prefer makes c (from Client) offer group g first to host (host:port): the group a host took in an earlier run
// (state.json's last TLS group), so a new process does not pay a refused handshake and a second connection on every
// request. If the host refuses g, the other groups are tried as before.
func Prefer(c *http.Client, host string, g tls.CurveID) {
	if p, ok := c.Transport.(policy); ok {
		if i := slices.Index(Groups, g); i >= 0 {
			p.host.Store(host, i)
		}
	}
}

// Refused: err is the server refusing the handshake (a handshake_failure or insufficient_security alert), what a
// server sends when it does not do the one group offered. Anything else (a certificate, a reset, a timeout, our own
// VerifyConnection) is not retried with the next group.
func Refused(err error) bool {
	var oe *net.OpError
	if !errors.As(err, &oe) || oe.Op != "remote error" || oe.Err == nil {
		return false
	}
	m := oe.Err.Error()
	return m == "tls: handshake failure" || m == "tls: insufficient security"
}

func (p policy) RoundTrip(r *http.Request) (*http.Response, error) {
	switch r.URL.Scheme {
	case "https":
	case "http":
		if !PlainOK(r.URL.Hostname()) {
			return nil, fmt.Errorf("PQ policy: plain http to %s refused; use https", r.URL.Hostname())
		}
		if p.tr != nil {
			p.tr.set("none (plain http, private host)")
		}
		return p.rts[0].RoundTrip(r)
	default:
		return nil, fmt.Errorf("PQ policy: scheme %q refused", r.URL.Scheme)
	}
	start := 0
	if v, ok := p.host.Load(r.URL.Host); ok {
		start = v.(int)
	}
	for n := 0; ; n++ {
		i := (start + n) % len(p.rts) // the preferred group first, then the others in order
		req := r
		if n > 0 {
			if r.Body != nil && r.Body != http.NoBody && r.GetBody == nil {
				return nil, fmt.Errorf("PQ TLS: %s refused %v and the request body cannot be resent", r.URL.Host, Groups[(i+len(Groups)-1)%len(Groups)])
			}
			req = r.Clone(r.Context())
			if r.GetBody != nil {
				b, err := r.GetBody()
				if err != nil {
					return nil, err
				}
				req.Body = b
			}
		}
		resp, err := p.rts[i].RoundTrip(req)
		if err != nil && Refused(err) && n+1 < len(p.rts) {
			continue
		}
		if err == nil && n > 0 {
			p.host.Store(r.URL.Host, i)
		}
		return resp, err
	}
}

// CheckURL fails early on a URL the policy would refuse.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" || (u.Scheme == "http" && PlainOK(u.Hostname())) {
		return nil
	}
	return fmt.Errorf("PQ policy: %s refused (https, or http to this computer only)", raw)
}
