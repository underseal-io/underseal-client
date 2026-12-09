// Package client is the Underseal client: one device key (set up once, with the user's Allow, then approved in the
// browser), text -> encrypted request -> decrypted answer. The client is bytes + encrypt only; the server sees ciphertexts, the sealed question
// and the public half of the device key. DESIGN.md is the map.
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"underseal.dev/client/internal/browser"
	"underseal.dev/client/internal/ckks"
	"underseal.dev/client/internal/devkey"
	"underseal.dev/client/internal/keyimage"
	"underseal.dev/client/internal/keystore"
	"underseal.dev/client/internal/pqc"
)

// DevicePreset is the parameter set of the device key.
const DevicePreset = devkey.Preset

// SetupText is the one-time confirm screen's text.
const SetupText = "Underseal will create an encryption key on this device. It never leaves this machine; only its " +
	"public half is registered with your account.\n\nIf this key is ever lost there is nothing to recover: requests " +
	"are one-shot, so you just create a new key."

// DefaultAPIURL is the product API (a fresh install works with no settings). UNDERSEAL_API_URL or api_url override it.
const DefaultAPIURL = "https://api.underseal.io"

// Config is config.json in the config dir, overridden by the environment.
type Config struct {
	APIURL            string `json:"api_url"`             // UNDERSEAL_API_URL; default DefaultAPIURL
	CAFile            string `json:"ca_file"`             // UNDERSEAL_CA_FILE: an extra root CA (a local stack)
	QuestionKeySHA256 string `json:"question_key_sha256"` // UNDERSEAL_QUESTION_KEY_SHA256: pin; else trust on first use
	DeviceName        string `json:"device_name"`         // UNDERSEAL_DEVICE_NAME; default the hostname
}

// Device is the set-up key's public record (state.json; nothing secret).
type Device struct {
	Fingerprint string    `json:"fingerprint"` // us1:SHA256:...
	Preset      string    `json:"preset"`
	KeyID       string    `json:"key_id"`
	Created     time.Time `json:"created"`
	Store       string    `json:"store"` // keychain | file
	StoreWhere  string    `json:"store_where"`
}

// Registration is this device's key on the server (the browser approval; the credential is in the keystore).
type Registration struct {
	ID           string    `json:"id"` // the server's keyId
	Fingerprint  string    `json:"fingerprint"`
	Server       string    `json:"server"`
	KeySet       string    `json:"key_set"`
	RegisteredAt time.Time `json:"registered_at"` // zero until the upload is activated
	Bytes        int       `json:"bytes"`
}

// State is state.json (0600): public records only.
type State struct {
	Device      *Device           `json:"device,omitempty"`
	Key         *Registration     `json:"key,omitempty"`
	QuestionKey map[string]string `json:"question_key_pins,omitempty"` // api url -> pinned sha256 of the MLKEM1024-P384 question key
	LastTLS     *TLSSeen          `json:"last_tls,omitempty"`
	Org         *OrgSeen          `json:"org,omitempty"` // the org's settings as last answered
}

// OrgSeen is the organization's "allow send anyway" setting as the server last answered it (the key's
// activation, or a score response's AllowSendHeader). The hook reads it when the check cannot run, so it must be known
// with the service down; unknown, from another API URL, older than OrgMaxAge or dated in the future counts as off.
type OrgSeen struct {
	AllowSendAnyway bool      `json:"allow_send_anyway"`
	At              time.Time `json:"at"`
	URL             string    `json:"url"`
}

// AllowSendHeader is the score response header carrying the org's "allow send anyway" setting: "1" on, "0" off
// (PROTOCOL.md). Absent: the server does not say, and the cached value stands.
const AllowSendHeader = "X-Underseal-Allow-Send"

// OrgMaxAge bounds how long a cached org setting is trusted: past it the hook treats "allow send anyway" as off.
const OrgMaxAge = 7 * 24 * time.Hour

// orgAllows: whether the cached org setting allows sending a prompt that could not be checked, now (read from disk, no
// lock: the hook calls it while a check may still hold c.mu).
func (c *Client) orgAllows(now time.Time) bool {
	st, err := readState(c.Dir)
	o := st.Org
	return err == nil && o != nil && o.AllowSendAnyway && o.URL == c.cfg.APIURL && !o.At.After(now.Add(5*time.Minute)) &&
		now.Sub(o.At) <= OrgMaxAge
}

// seeOrg records the org setting a server answered (c.mu held; saved with fOrg).
func (c *Client) seeOrg(allow bool) {
	c.st.Org = &OrgSeen{AllowSendAnyway: allow, At: time.Now().UTC().Truncate(time.Second), URL: c.cfg.APIURL}
}

// TLSSeen is the key exchange of the last request.
type TLSSeen struct {
	Group string    `json:"group"`
	At    time.Time `json:"at"`
	URL   string    `json:"url"`
}

// Client is one config dir's client. Safe for concurrent use.
type Client struct {
	timing    io.Writer // --timing (SetTiming)
	lastPhase time.Time

	Dir     string
	cfg     Config
	opt     Options
	ks      *keystore.Store
	tracker *pqc.Tracker
	mu      sync.Mutex
	st      State
	pending map[string]*pending
	scans   []*scan    // Decide calls waiting for mu: the next request groups those with its questions (DecideMany)
	scansMu sync.Mutex // guards scans (held briefly, never with a request in flight)
	maxWin  int        // the last plan's max_windows (0: not known yet, or the server has no cap); under mu
	signin  *SignIn
	browser browser.Opener
	tlsMu   sync.Mutex // guards st.LastTLS (and st's replacement in reload): requests run beside each other and saves
	hcOnce  sync.Once
	hc      *http.Client // one PQ client per Client: one transport (reused connections, one handshake)
	hcErr   error
	progW   io.Writer // SetUploadProgress: where the server key upload reports (nil: silent)
	progTTY bool
}

type pending struct {
	master  []byte
	fp      keyimage.Fingerprint
	keyID   string
	expires time.Time
}

// Options are what a caller (main, tests) may inject; the zero value is production.
type Options struct {
	Keyring   keystore.Keyring // nil: the OS keychain
	RootCAs   *x509.CertPool   // nil: the system roots (+ UNDERSEAL_CA_FILE on a local stack)
	Master    []byte           // a fixed 32-byte master seed (golden-vector tests); nil: crypto/rand
	NoBrowser bool             // never open the browser (also UNDERSEAL_NO_BROWSER)
}

// DefaultDir is UNDERSEAL_HOME, else <user config dir>/underseal.
func DefaultDir() string {
	if d := os.Getenv("UNDERSEAL_HOME"); d != "" {
		return d
	}
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "underseal")
}

// PluginAPIURLEnv is the plugin's api_url option as Claude Code exports it to hook commands.
const PluginAPIURLEnv = "CLAUDE_PLUGIN_OPTION_API_URL"

// Open loads the config dir (creating it 0700).
func Open(dir string, opt Options) (*Client, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	c := &Client{Dir: dir, opt: opt, tracker: &pqc.Tracker{}, pending: map[string]*pending{}}
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		if err := json.Unmarshal(b, &c.cfg); err != nil {
			return nil, fmt.Errorf("config.json: %w", err)
		}
	}
	// The plugin's api_url option: Claude Code passes it to the MCP server as UNDERSEAL_API_URL (.mcp.json) but to the
	// hooks only as CLAUDE_PLUGIN_OPTION_API_URL, so the hooks read it here (UNDERSEAL_API_URL still wins).
	for _, env := range []string{PluginAPIURLEnv, "UNDERSEAL_API_URL"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" && !strings.HasPrefix(v, "${") {
			c.cfg.APIURL = v
		}
	}
	for env, f := range map[string]*string{"UNDERSEAL_CA_FILE": &c.cfg.CAFile,
		"UNDERSEAL_QUESTION_KEY_SHA256": &c.cfg.QuestionKeySHA256,
		"UNDERSEAL_DEVICE_NAME":         &c.cfg.DeviceName} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" && !strings.HasPrefix(v, "${") {
			*f = v
		}
	}
	if c.cfg.DeviceName == "" {
		c.cfg.DeviceName, _ = os.Hostname()
	}
	if c.cfg.APIURL == "" {
		c.cfg.APIURL = DefaultAPIURL
	}
	c.browser.Disabled = opt.NoBrowser || os.Getenv("UNDERSEAL_NO_BROWSER") != ""
	st, err := readState(dir)
	if err != nil {
		return nil, err
	}
	c.st = st
	recorded := ""
	if c.st.Device != nil {
		recorded = c.st.Device.Store
	}
	c.ks = keystore.Open(dir, opt.Keyring, recorded)
	return c, nil
}

// deviceKey and serverKey make the device key and its server key (variables so the tests, which all use one vector
// seed, build each once per run instead of once per test).
var (
	deviceKey func(master []byte) (*ckks.SecretKey, keyimage.Fingerprint, error) = devkey.Derive
	serverKey func(sk *ckks.SecretKey, p *devkey.Plan) ([]byte, error)           = devkey.ServerKey
)

// Preview is the setup confirm screen: nothing is stored or sent until Confirm(Token).
type Preview struct {
	Text        string `json:"text"`
	Image       string `json:"image"`
	Fingerprint string `json:"fingerprint"`
	Where       string `json:"where"`
	Token       string `json:"confirm_token"`
}

// ErrSetUp means a device key exists already.
var ErrSetUp = errors.New("this device already has an Underseal key")

// SetupPreview generates a candidate key in memory only and returns its image. The key is discarded unless
// Confirm is called with the token within 15 minutes.
func (c *Client) SetupPreview() (*Preview, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload() // another process may have changed it
	if c.st.Device != nil {
		return nil, ErrSetUp
	}
	master := make([]byte, 32)
	if c.opt.Master != nil {
		copy(master, c.opt.Master)
	} else if _, err := rand.Read(master); err != nil {
		return nil, err
	}
	sk, fp, err := deviceKey(master)
	if err != nil {
		return nil, err
	}
	tok := make([]byte, 12)
	rand.Read(tok)
	t := hex.EncodeToString(tok)
	for k, p := range c.pending { // one candidate at a time
		clear(p.master)
		delete(c.pending, k)
	}
	c.pending[t] = &pending{master, fp, sk.KeyID, time.Now().Add(15 * time.Minute)}
	sk.Wipe()
	return &Preview{SetupText, fp.Image, fp.Text, c.ks.Where(), t}, nil
}

// SetupCancel discards a candidate key.
func (c *Client) SetupCancel(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p, ok := c.pending[token]; ok {
		clear(p.master)
		delete(c.pending, token)
	}
}

// SetupConfirm stores the previewed key (the user's Allow). StartSignIn then registers its public half.
func (c *Client) SetupConfirm(token string) (*Device, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload() // another process may have changed it
	p, ok := c.pending[token]
	if !ok || time.Now().After(p.expires) {
		return nil, fmt.Errorf("no pending setup for that confirm token (expired or already used); run setup again")
	}
	delete(c.pending, token)
	defer clear(p.master)
	if c.st.Device != nil {
		return nil, ErrSetUp
	}
	if err := c.ks.Set(p.master); err != nil {
		return nil, fmt.Errorf("storing the key in %s: %w", c.ks.Where(), err)
	}
	c.st.Device = &Device{p.fp.Text, DevicePreset, p.keyID, time.Now().UTC().Truncate(time.Second), c.ks.Kind(), c.ks.Where()}
	c.st.Key = nil
	return c.st.Device, c.save(fDevice, fKey)
}

// Reset revokes this device's key on the server (best effort) and deletes it here (no recovery: a new setup makes a
// new key).
func (c *Client) Reset() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload() // another process may have changed it
	if cred, _ := c.ks.Credential(); cred != "" && c.st.Key != nil && c.st.Key.Server == c.cfg.APIURL {
		c.call(context.Background(), SmallTimeout, "DELETE", "/api/keys/"+c.st.Key.ID, nil, nil, cred)
	}
	if err := c.ks.Delete(); err != nil {
		return err
	}
	c.st.Device, c.st.Key, c.st.Org = nil, nil, nil
	return c.save(fDevice, fKey, fOrg)
}

// KeyChange is the alert when the key this device now holds is not the one it registered.
type KeyChange struct {
	Reason string `json:"reason"`
	Old    string `json:"old"`
	New    string `json:"new"`
	Images string `json:"images"` // old and new key images side by side
}

func keyChange(reason, oldText, newText string) *KeyChange {
	img := func(t string) string {
		if t == "" {
			return "(none)"
		}
		d, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(t, "us1:SHA256:"))
		if err != nil {
			return t
		}
		return keyimage.Randomart("SHA256", d, keyimage.Title)
	}
	return &KeyChange{reason, oldText, newText, keyimage.SideBySide("registered "+short(oldText), img(oldText), "now "+short(newText), img(newText))}
}

func short(t string) string {
	if len(t) > 22 {
		return t[11:19]
	}
	return t
}

// loadKey reads the device key and checks it against the recorded fingerprint.
// requestKey is loadKey for a request: the secret from the seed alone, checked against the key id stored at setup
// (no public identity rebuilt: a request costs a few ms, not the 3 MB out key). Without a stored key id: loadKey.
func (c *Client) requestKey() (*ckks.SecretKey, keyimage.Fingerprint, *KeyChange, error) {
	d := c.st.Device
	if d == nil || d.KeyID == "" || d.Preset != DevicePreset || (c.st.Key != nil && c.st.Key.Fingerprint != d.Fingerprint) {
		return c.loadKey()
	}
	m, err := c.ks.Get()
	if err != nil || m == nil {
		return c.loadKey() // its own errors and alerts
	}
	sk, err := devkey.Secret(m)
	clear(m)
	if err != nil {
		return nil, keyimage.Fingerprint{}, nil, err
	}
	if sk.KeyID != d.KeyID {
		sk.Wipe()
		return c.loadKey() // the full check names the change
	}
	return sk, keyimage.Fingerprint{Text: d.Fingerprint}, nil, nil
}

func (c *Client) loadKey() (*ckks.SecretKey, keyimage.Fingerprint, *KeyChange, error) {
	if c.st.Device == nil {
		return nil, keyimage.Fingerprint{}, nil, fmt.Errorf("%w: run setup (`underseal setup`, or /underseal:setup in Claude Code; "+
			"it shows the key image and asks once before creating anything)", ErrNotSetUp)
	}
	m, err := c.ks.Get()
	if err != nil {
		return nil, keyimage.Fingerprint{}, nil, fmt.Errorf("reading the device key from %s: %w", c.ks.Where(), err)
	}
	if m == nil {
		return nil, keyimage.Fingerprint{}, keyChange("the device key is missing from "+c.ks.Where()+" (lost keys are not "+
			"recoverable: reset and set up a new key)", c.st.Device.Fingerprint, ""), fmt.Errorf("device key missing")
	}
	sk, fp, err := deviceKey(m)
	clear(m)
	if err != nil {
		return nil, fp, nil, err
	}
	if c.st.Device.Preset != DevicePreset { // set up by an older client: not a key change, a new parameter set
		return nil, fp, nil, fmt.Errorf("this device's key is for preset %s and the service now uses %s: reset and run "+
			"setup again (`underseal reset`, then `underseal setup` or /underseal:setup; a new key, nothing is sent until then)", c.st.Device.Preset, DevicePreset)
	}
	if fp.Text != c.st.Device.Fingerprint {
		return nil, fp, keyChange("the key in "+c.ks.Where()+" is not the key this device registered", c.st.Device.Fingerprint, fp.Text),
			fmt.Errorf("device key changed")
	}
	if r := c.st.Key; r != nil && r.Fingerprint != fp.Text {
		return nil, fp, keyChange("the server key "+r.ID+" was registered with another key", r.Fingerprint, fp.Text), fmt.Errorf("registered key changed")
	}
	return sk, fp, nil, nil
}

// ---------------------------------------------------------------------------------------------------- API calls

// apiErr is a server error answer: JSON {"error", "check"?, "question"?, "review"?} (a 400 check, or the 403 safety
// refusal; its review offer: review.go).
type apiErr struct {
	Code     int
	Msg      string
	Check    string
	Question string
	Review   *Review
	// Lost: an earlier attempt of the same request (ReqID) failed on the way back (Lost says how), so the server may
	// have answered and charged it; this answer (a 402 or 409) is to the retry, not to the request.
	Lost  string
	ReqID string
}

func (e *apiErr) Error() string {
	if e.Lost != "" {
		return fmt.Sprintf("no answer arrived for request %s (%s): the server may have answered and charged it. "+
			"Its retry was refused: %s. Check Usage on the Billing page of the Underseal console for request %s",
			e.ReqID, e.Lost, e.base(), e.ReqID)
	}
	return e.base()
}

// lostErr: a POST whose whole body went through got no usable answer (its attempt timed out, its connection dropped,
// or a 5xx came back): the server may have served and charged it, so it is not sent again.
type lostErr struct {
	ReqID string
	Err   error
}

func (e *lostErr) Error() string {
	return fmt.Sprintf("no answer arrived for request %s (%v): the server may have answered and charged it, so it was "+
		"not sent again. Check Usage on the Billing page of the Underseal console for request %s", e.ReqID, e.Err, e.ReqID)
}

func (e *lostErr) Unwrap() error { return e.Err }

func (e *apiErr) base() string {
	if e.SafetyUnavailable() {
		msg := strings.TrimSpace(e.Msg)
		if msg == "" {
			msg = "the safety check is unavailable right now"
		}
		return fmt.Sprintf("%s (HTTP 503). %s", strings.TrimRight(msg, "."), NotCharged)
	}
	if e.busy() { // a gateway's own error page says nothing to the person
		return fmt.Sprintf("the server is restarting or busy (HTTP %d)", e.Code)
	}
	m := fmt.Sprintf("the server answered HTTP %d", e.Code)
	if msg := strings.TrimSpace(e.Msg); msg != "" { // the server's own sentence first, the status after it
		m = fmt.Sprintf("%s (HTTP %d)", msg, e.Code)
	}
	if e.Check != "" {
		m += " (check " + e.Check
		if e.Question != "" {
			m += fmt.Sprintf(", question %q", e.Question)
		}
		m += ")"
	}
	return m
}

// busy: a 502, 503 or 504 (a gateway with no server behind it yet, or one that did not answer in time).
func (e *apiErr) busy() bool { return e.Code == 502 || e.Code == 503 || e.Code == 504 }

// BusyErr is a setup step (sign-in, key plan, key upload, joining) that met a 502, 503 or 504: the server is
// restarting or busy. Nothing in setup is charged, so running it again is safe.
type BusyErr struct{ Err error }

func (e *BusyErr) Error() string {
	return "The server is restarting or busy. Run setup again in a minute."
}
func (e *BusyErr) Unwrap() error { return e.Err }

// setupBusy turns *err into a BusyErr when it is a 502, 503 or 504 (a deferred call in each setup step).
func setupBusy(err *error) {
	var ae *apiErr
	var be *BusyErr
	if *err != nil && !errors.As(*err, &be) && errors.As(*err, &ae) && ae.busy() {
		*err = &BusyErr{*err}
	}
}

// Safety is the 403 safety refusal: the whole request refused for question Question. Never sendable anyway.
func (e *apiErr) Safety() bool { return e.Code == 403 && e.Check == "safety" }

// SafetyUnavailable: the server's safety check could not run (503, check "safety_unavailable"), so the request was
// refused before any work and not charged: safe to send again; never "may have been charged".
func (e *apiErr) SafetyUnavailable() bool { return e.Code == 503 && e.Check == "safety_unavailable" }

// NotCharged is the sentence after a safety_unavailable answer.
const NotCharged = "Not charged; safe to resend."

// roots is the TLS trust: the system roots, plus UNDERSEAL_CA_FILE's certificates (a local stack's own CA).
func (c *Client) roots() (*x509.CertPool, error) {
	if c.opt.RootCAs != nil {
		return c.opt.RootCAs, nil
	}
	if c.cfg.CAFile == "" {
		return nil, nil
	}
	if u, err := url.Parse(c.cfg.APIURL); err != nil || !pqc.PlainOK(u.Hostname()) { // a custom CA is for a local stack only
		return nil, fmt.Errorf("UNDERSEAL_CA_FILE is only used with an API on this computer (API %s)", c.cfg.APIURL)
	}
	pem, err := os.ReadFile(c.cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("UNDERSEAL_CA_FILE: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("UNDERSEAL_CA_FILE %s: no PEM certificate", c.cfg.CAFile)
	}
	return pool, nil
}

// httpClient is the Client's one PQ HTTP client, built on first use and reused for every request.
func (c *Client) httpClient() (*http.Client, error) {
	c.hcOnce.Do(func() {
		roots, err := c.roots()
		if err != nil {
			c.hcErr = err
			return
		}
		c.hc = pqc.Client(c.tracker, 0, roots) // no client-wide timeout: each call carries its own deadline
		// the group the API took last run first: no refused handshake (a second connection) on every new process
		if lt := c.lastTLS(); lt != nil && lt.URL == c.cfg.APIURL {
			if u, err := url.Parse(lt.URL); err == nil {
				for _, g := range pqc.Groups {
					if g.String() == lt.Group {
						pqc.Prefer(c.hc, u.Host, g) // the request URL's Host, as the policy keys it
					}
				}
			}
		}
	})
	return c.hc, c.hcErr
}

// Per-phase timeouts: a small JSON call gets SmallTimeout; the score and key-upload bodies get a base plus
// their size at MinRate (a slow office uplink), so a large request on a slow link is not cut off and a hung small
// call fails in seconds. Variables so tests can shorten them.
var (
	SmallTimeout = 20 * time.Second
	ScoreBase    = 5 * time.Minute // covers a cold start of the scoring service
	UploadBase   = time.Minute
	MinRate      = 256 << 10 // bytes per second
)

// MinAttempt: no score attempt is cut before this (the service's ceiling on one request). A request
// still running at the cut is never sent again (retry), so a short cut would only lose answers.
const MinAttempt = 100 * time.Second

// scoreTimeout: one score attempt's allowance for an n-byte body: ScoreBase plus the body at MinRate, never under
// MinAttempt.
func scoreTimeout(n int) time.Duration { return max(sized(ScoreBase, n), MinAttempt) }

// MaxRetryWait caps a server's Retry-After (a value of 3600 must not stall the tool for an hour).
const MaxRetryWait = 30 * time.Second

// Retries: extra attempts after a refused connection, a 429, 502, 503, 504 or a dropped connection (for a POST only
// while its body had not all gone through: retry). GetRetries: the same for a GET (the plan, the question key, a
// review's status), which is never charged: 1, 2, 4, 8 and 16 s apart, about half a minute, so a server restarting
// behind its gateway is waited out.
const (
	Retries    = 2
	GetRetries = 5
)

// sized: base plus the time n bytes take at MinRate.
func sized(base time.Duration, n int) time.Duration {
	return base + time.Duration(n)*time.Second/time.Duration(MinRate)
}

// sleep waits between attempts (a test replaces it).
var sleep = sleepCtx

// sleepCtx waits d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// retryAfter: the server's Retry-After in seconds, capped at MaxRetryWait (absent or invalid: def).
func retryAfter(h http.Header, def time.Duration) time.Duration {
	if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s >= 0 {
		return min(time.Duration(s)*time.Second, MaxRetryWait)
	}
	return def
}

// transient: whether err is worth another attempt of a repeatable request, and after how long. A refused connection,
// busy or unavailable answers (429, 502, 503, 504) and a connection dropped mid-request are; a timeout of the attempt
// itself, a cancellation and every other answer are not.
func transient(err error, h http.Header, try int) (time.Duration, bool) {
	backoff := time.Duration(1<<try) * time.Second
	var ae *apiErr
	switch {
	case err == nil, errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return 0, false
	case errors.As(err, &ae):
		if ae.SafetyUnavailable() { // final: refused and not charged; the person resends
			return 0, false
		}
		switch ae.Code {
		case 429, 502, 503, 504:
			return retryAfter(h, backoff), true
		}
		return 0, false
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), errors.Is(err, io.EOF),
		errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNREFUSED), dialFailed(err):
		return backoff, true
	}
	return 0, false
}

// dialFailed: err is a failure to connect (nothing was sent).
func dialFailed(err error) bool {
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "dial"
}

// retry is call for a request that is safe to repeat (a GET, or the score POST, whose request id the server
// de-duplicates): up to Retries more attempts on a transient failure.
//
// A POST is sent again only while its body had not all gone through (a refused connection, or a busy answer or drop
// before the upload ended), or after a 429 (rate limited: refused, never run): once the body is through, the server
// may be working on it, and a re-send runs it again. Such an attempt that gets no usable answer (a timeout, a drop, a 5xx) ends as lostErr, never re-sent. A POST
// retried after an attempt that got no answer and then refused 402 or 409 says so (apiErr.Lost), never a bare "Out of
// credits".
func (c *Client) retry(ctx context.Context, timeout time.Duration, method, path string, body []byte, hdr map[string]string, cred string) ([]byte, http.Header, error) {
	return c.retryB(ctx, timeout, method, path, reqBody{b: body}, hdr, cred)
}

// retryB is retry with the body from src (bytes, or a stream still being made: every attempt reads it from its start).
func (c *Client) retryB(ctx context.Context, timeout time.Duration, method, path string, body reqBody, hdr map[string]string, cred string) ([]byte, http.Header, error) {
	lost := ""
	for try := 0; ; try++ {
		var wrote atomic.Bool
		b, h, err := c.callW(ctx, timeout, method, path, body, hdr, cred, nil, &wrote)
		var ae *apiErr
		if lost != "" && method == "POST" && errors.As(err, &ae) && (ae.Code == 402 || ae.Code == 409) {
			ae.Lost, ae.ReqID = lost, hdr["X-Underseal-Req"]
		}
		wait, again := transient(err, h, try)
		if method == "POST" && err != nil && wrote.Load() {
			if !errors.As(err, &ae) || (ae.Code >= 500 && !ae.SafetyUnavailable()) { // no answer, or one that may follow a served request
				return b, h, &lostErr{ReqID: hdr["X-Underseal-Req"], Err: err}
			}
			again = again && ae.Code == 429 // rate limited: refused, never run; any other answer to the whole body is final
		}
		limit := Retries
		if method == "GET" {
			limit = GetRetries
		}
		if !again || try >= limit || ctx.Err() != nil {
			return b, h, err
		}
		if lost == "" {
			lost = "the first attempt ended with: " + err.Error()
		}
		if err := sleep(ctx, wait); err != nil {
			return nil, nil, err
		}
	}
}

// call makes one request within timeout (and ctx). path is under the API URL, or an absolute URL (the key upload);
// cred adds the Bearer.
func (c *Client) call(ctx context.Context, timeout time.Duration, method, path string, body []byte, hdr map[string]string, cred string) ([]byte, http.Header, error) {
	return c.callP(ctx, timeout, method, path, body, hdr, cred, nil)
}

// callP is call reporting the body's bytes as they are sent to prog (nil: none). The body, its Content-Length and
// every header are the same either way.
func (c *Client) callP(ctx context.Context, timeout time.Duration, method, path string, body []byte, hdr map[string]string, cred string, prog *progress) ([]byte, http.Header, error) {
	return c.callW(ctx, timeout, method, path, reqBody{b: body}, hdr, cred, prog, nil)
}

// callW is callP that sets wrote (nil: none) once the whole request, body included, has been written to the
// connection (httptrace WroteRequest without an error): from then on the server may be working on it.
func (c *Client) callW(ctx context.Context, timeout time.Duration, method, path string, body reqBody, hdr map[string]string, cred string, prog *progress, wrote *atomic.Bool) ([]byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if wrote != nil {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(i httptrace.WroteRequestInfo) {
			if i.Err == nil {
				wrote.Store(true)
			}
		}})
	}
	u := path
	if !strings.Contains(path, "://") {
		u = strings.TrimRight(c.cfg.APIURL, "/") + path
	}
	if err := pqc.CheckURL(u); err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body.open())
	if err != nil {
		return nil, nil, err
	}
	if prog != nil || body.s != nil { // same length and bytes; a transport retry (GetBody) starts the count again
		req.Body = io.NopCloser(&progressReader{body.open(), prog})
		req.GetBody = func() (io.ReadCloser, error) {
			prog.reset()
			return io.NopCloser(&progressReader{body.open(), prog}), nil
		}
		req.ContentLength = int64(body.len())
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}
	if u != path { // an API call (not a presigned key-store URL): ask for the multipart form of any upload link
		req.Header.Set(UploadHeader, UploadMultipart)
	}
	req.Header.Set("User-Agent", "underseal-client/"+Version)
	hc, err := c.httpClient()
	if err != nil {
		return nil, nil, err
	}
	resp, err := hc.Do(req)
	if g, at := c.tracker.Last(); g != "" {
		c.tlsMu.Lock()
		c.st.LastTLS = &TLSSeen{g, at, c.cfg.APIURL}
		c.tlsMu.Unlock()
	}
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != 200 && resp.StatusCode != 201 && resp.StatusCode != 202 { // 201: POST /api/feedback; 202: POST /api/reviews filed
		var e struct {
			Error, Check, Question string
			Review                 *Review
		}
		if json.Unmarshal(b, &e) != nil || e.Error == "" {
			e.Error = strings.TrimSpace(string(b))
		}
		return nil, resp.Header, &apiErr{Code: resp.StatusCode, Msg: e.Error, Check: e.Check, Question: e.Question, Review: e.Review}
	}
	return b, resp.Header, nil
}

func (c *Client) postJSON(path string, in any, out any, cred string) error {
	b, _ := json.Marshal(in)
	r, _, err := c.call(context.Background(), SmallTimeout, "POST", path, b, map[string]string{"Content-Type": "application/json"}, cred)
	if err != nil || out == nil {
		return err
	}
	return json.Unmarshal(r, out)
}

// questionKey fetches GET /api/question_key and checks it against the pin (config, else the first one seen).
// fetchQuestionKey is GET /api/question_key, checked (checkQuestionKey).
func (c *Client) fetchQuestionKey(ctx context.Context) ([]byte, error) {
	b, _, err := c.retry(ctx, SmallTimeout, "GET", "/api/question_key", nil, nil, "")
	if err != nil {
		return nil, fmt.Errorf("question key: %w", err)
	}
	var q struct{ Kem, Key, Sha256 string }
	if err := json.Unmarshal(b, &q); err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(q.Key)
	if err != nil || q.Kem != pqc.Kem {
		return nil, fmt.Errorf("question key: not an %s public key (server kem %q): refusing to send the question", pqc.Kem, q.Kem)
	}
	return c.checkQuestionKey(key)
}

// checkQuestionKey refuses a question key of the wrong size or one that differs from the pin, and pins it.
func (c *Client) checkQuestionKey(key []byte) ([]byte, error) {
	if len(key) != pqc.QuestionKeyBytes {
		return nil, fmt.Errorf("question key: not an %s public key: refusing to send the question", pqc.Kem)
	}
	h := sha256.Sum256(key)
	got := hex.EncodeToString(h[:])
	pin := c.cfg.QuestionKeySHA256
	if pin == "" {
		pin = c.st.QuestionKey[c.cfg.APIURL]
	}
	if pin != "" && pin != got {
		return nil, fmt.Errorf("the server's question key changed (pinned sha256 %s, now %s): refusing to send the question", pin, got)
	}
	if c.st.QuestionKey == nil {
		c.st.QuestionKey = map[string]string{}
	}
	c.st.QuestionKey[c.cfg.APIURL] = got
	return key, nil
}

// Plan is the public key plan GET /api/plan answers: what the server key and the
// encryption need. Nothing in it is secret.
type Plan struct {
	Preset    string         `json:"preset"`
	Layout    string         `json:"layout"`
	InLevel   int            `json:"in_level"`
	InScale   float64        `json:"in_scale"`
	Input     map[string]any `json:"input"` // the input layout: must be InputLayouts[layout] filled for the preset exactly
	KeySet    string         `json:"key_set"`
	RotLevels map[string]int `json:"rot_levels"`
	RelinTop  int            `json:"relin_top"`
	Order     []string       `json:"order"`   // first-use order of the server key's parts
	Readout   string         `json:"readout"` // the default answer format (ckks.Readouts)
	Cats      []string       `json:"cats"`
	// MaxWindows: the most windows one request may carry (the server answers 413 over it). 0:
	// the plan does not say, and only the server checks.
	MaxWindows int `json:"max_windows"`
}

// PlanJSON is the raw GET /api/plan answer (public: no credential), for `underseal check`.
func (c *Client) PlanJSON(ctx context.Context) ([]byte, error) {
	b, _, err := c.retry(ctx, SmallTimeout, "GET", "/api/plan", nil, nil, "")
	if err != nil {
		return nil, fmt.Errorf("key plan: %w", err)
	}
	return b, nil
}

// TLSCheck is one GET /api/plan with no retry, for `underseal check --tls`: group is the key exchange the handshake
// negotiated (the client offers X25519MLKEM768 then SecP384r1MLKEM1024 and refuses anything else, so a handshake
// error names a server or proxy that does neither).
func (c *Client) TLSCheck(ctx context.Context) (api, group string, status int, err error) {
	hc, err := c.httpClient()
	if err != nil {
		return c.cfg.APIURL, "", 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, SmallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(c.cfg.APIURL, "/")+"/api/plan", nil)
	if err != nil {
		return c.cfg.APIURL, "", 0, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return c.cfg.APIURL, "", 0, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.TLS != nil {
		group = resp.TLS.CurveID.String()
	} else {
		group = "none (plain http)"
	}
	return c.cfg.APIURL, group, resp.StatusCode, nil
}

func (c *Client) plan(ctx context.Context) (*Plan, error) {
	b, _, err := c.retry(ctx, SmallTimeout, "GET", "/api/plan", nil, nil, "")
	if err != nil {
		return nil, fmt.Errorf("key plan: %w", err)
	}
	return AcceptPlan(b)
}

// Supported is what this client speaks (supported.json publishes it): a server plan with another preset or layout,
// or another input for them, is refused. `underseal check --plan` runs AcceptPlan on a server's plan before a roll.
// It is DevicePreset with each of PayloadLayouts, so the list cannot drift from what plan() and encrypt() take.
var Supported = func() (s []SupportedPlan) {
	for _, l := range PayloadLayouts {
		s = append(s, SupportedPlan{DevicePreset, l})
	}
	return s
}()

// SupportedPlan is one supported.json "plans" entry.
type SupportedPlan struct {
	Preset string `json:"preset"`
	Layout string `json:"layout"`
}

// AcceptPlan parses a GET /api/plan answer and refuses one this client cannot use: its preset, layout and input
// must be Supported (the input exactly InputLayouts' template for the layout, filled for the preset).
func AcceptPlan(b []byte) (*Plan, error) {
	var p Plan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("server plan: %w", err)
	}
	if p.Preset != DevicePreset || !slices.Contains(PayloadLayouts, p.Layout) {
		return nil, fmt.Errorf("server plan: preset %s layout %s; this client speaks %s / %s (update the client)", p.Preset, p.Layout, DevicePreset, strings.Join(PayloadLayouts, " or "))
	}
	want, err := inputLayout(p.Preset, p.Layout)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(p.Input, want) {
		return nil, fmt.Errorf("server plan: input %v; this client writes %v (update the client)", p.Input, want)
	}
	return &p, nil
}

// PayloadLayouts are the payloads this client writes, the plan's "layout" picking one: hb-digit-v1 (two ciphertexts a
// 256-byte window, the window's half bytes as base-4 digits; raw padded bytes, the subset of c0 on the wire).
var PayloadLayouts = []string{ckks.DigitLayout}

// InputLayouts are the plan's "input" for each layout, embedded as templates: {k} = trace steps
// (log2(slots / 512); 6 on h16-g20-a31-l22) and {per} = slots >> k (512) follow the preset's ring. The plan's "input"
// must equal its layout's filled for the plan's preset (else the client refuses: it writes no other input).
var InputLayouts = map[string]string{ckks.DigitLayout: DigitInputLayout}

// DigitInputLayout is the hb-digit-v1 input spec, byte for byte as the server's plan states it.
const DigitInputLayout = `{"kind":"raw-bytes","layout":"hb-digit-v1","win_bytes":256,"windows_per_ct":1,"cts_per_window":2,"trace_k":{k},"period":{per},"pad_byte":0,"packing":"digit.digit_place: window m -> cts 2m (digit A = nib >> 2) and 2m + 1 (digit B = nib & 3) at the shifted placement (digit_slot), values digit.DIGIT_NODES; pad bytes 0","upload":"c0 coefficients j = 0 mod 2^{k} of each ct + its seed","meta":{"k":"ciphertexts in the request (2 a window)","layout":"hb-digit-v1","subset_k":"absent"}}`

// traceK is the preset's trace steps: one window (512 slots) a period.
func traceK(p *ckks.Params) int {
	return bits.Len(uint(p.Slots/(ckks.WinBytes/ckks.BytesPerPos*ckks.HbPerWin))) - 1
}

// InputFor is the plan "input" this client writes on preset and layout (InputLayouts filled), for checks outside the
// package.
func InputFor(preset, layout string) (map[string]any, error) { return inputLayout(preset, layout) }

func inputLayout(preset, layout string) (map[string]any, error) {
	pp, err := ckks.Preset(preset)
	if err != nil {
		return nil, err
	}
	tpl, ok := InputLayouts[layout]
	if !ok {
		return nil, fmt.Errorf("server plan: layout %s; this client speaks %s (update the client)", layout, strings.Join(PayloadLayouts, " or "))
	}
	k := traceK(pp)
	js := strings.NewReplacer("{k}", strconv.Itoa(k), "{per}", strconv.Itoa(pp.Slots>>k)).Replace(tpl)
	var m map[string]any
	if err := json.Unmarshal([]byte(js), &m); err != nil {
		return nil, err
	}
	return m, nil
}

// ---------------------------------------------------------------------------------------------------- sign-in

// SignIn is a started browser approval (PROTOCOL.md, device flow). With a server key file
// (StartSignInServerKeyFile) URL is the console's upload page for the code instead of the approve page.
type SignIn struct {
	URL      string `json:"url"`
	UserCode string `json:"user_code"`
	KeyFile  string `json:"server_key_file,omitempty"` // where the server key was written (file mode only)
	KeyBytes int    `json:"server_key_bytes"`
	done     chan struct{}
	err      error
	open     browser.Opener
	api      string
}

// Open opens the (already checked) approval link in the default browser, best effort: the caller shows it too.
func (s *SignIn) Open() { s.open.Open(s.URL, s.api) }

// Wait blocks until the approval, the key upload and the activation finish (or fail).
func (s *SignIn) Wait() error {
	<-s.done
	return s.err
}

// ErrNotSetUp means this device has no key yet; ErrNotSignedIn that its key is not registered (and active) on this
// API URL.
var (
	ErrNotSetUp    = errors.New("Underseal is not set up on this device")
	ErrNotSignedIn = errors.New("this computer is not signed in")
)

// ErrSigningIn means the browser approval is still open.
var ErrSigningIn = errors.New("waiting for the browser approval")

// StartSignIn makes this device's server key for the server's current key plan and opens a device sign-in; the rest
// (poll, upload, activate) runs in the background: SignIn.Wait. A second call while one is open returns it.
func (c *Client) StartSignIn() (*SignIn, error) { return c.startSignIn("") }

// StartSignInServerKeyFile is StartSignIn for a computer that cannot open the console: it writes the server key, and
// only the server key (evaluation keys, which compute on encrypted data and cannot decrypt), to path (new file, 0644;
// an existing file is refused) and does not upload it. The person uploads that file on the console's /keys/new with
// the code (SignIn.URL), which approves the code; the poll then gets the credential and activates the key once the
// upload has landed. The secret key stays in the keystore: nothing here reads it out.
func (c *Client) StartSignInServerKeyFile(path string) (*SignIn, error) {
	if path == "" {
		return nil, errors.New("a server key file path is required")
	}
	return c.startSignIn(path)
}

func (c *Client) startSignIn(keyFile string) (_ *SignIn, err error) {
	defer setupBusy(&err)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload() // another process may have changed it
	if c.signin != nil {
		select {
		case <-c.signin.done:
		default:
			return c.signin, nil
		}
	}
	sk, fp, alert, err := c.loadKey()
	if err != nil {
		if alert != nil {
			return nil, fmt.Errorf("%s", alert.Reason)
		}
		return nil, err
	}
	defer sk.Wipe()
	p, _, err := c.fetchServer(context.Background()) // caches the plan and question key for requests
	if err != nil {
		return nil, err
	}
	key, err := serverKey(sk, &devkey.Plan{Preset: p.Preset, KeySet: p.KeySet, RotLevels: p.RotLevels, RelinTop: p.RelinTop, Order: p.Order})
	if err != nil {
		return nil, err
	}
	if keyFile != "" {
		f, err := os.OpenFile(keyFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return nil, fmt.Errorf("writing the server key: %w", err)
		}
		_, err = f.Write(key)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(keyFile)
			return nil, fmt.Errorf("writing the server key: %w", err)
		}
	}
	var d struct {
		DeviceCode string `json:"deviceCode"`
		UserCode   string `json:"userCode"`
		URL        string `json:"url"`
		Interval   int    `json:"interval"`
	}
	if err := c.postJSON("/api/device", map[string]any{"hostname": c.cfg.DeviceName, "fp": fp.Text, "keySet": p.KeySet,
		"bytes": len(key), "crc32c": devkey.CRC32C(key)}, &d, ""); err != nil {
		return nil, fmt.Errorf("sign-in: %w", err)
	}
	raw := d.URL
	if keyFile != "" { // the console's upload page for this code, on the approve page's own origin
		u, err := url.Parse(d.URL)
		if err != nil {
			return nil, fmt.Errorf("sign-in: the server sent a link that is not a URL")
		}
		u.Path, u.RawQuery, u.Fragment = "/keys/new", url.Values{"code": {d.UserCode}}.Encode(), ""
		raw = u.String()
	}
	link, err := browser.Check(raw, c.cfg.APIURL) // shown and opened only if https on the API's own site
	if err != nil {
		return nil, err
	}
	s := &SignIn{URL: link, UserCode: d.UserCode, KeyFile: keyFile, KeyBytes: len(key), done: make(chan struct{}), open: c.browser, api: c.cfg.APIURL}
	c.signin = s
	go func() {
		defer close(s.done)
		s.err = c.finishSignIn(d.DeviceCode, max(d.Interval, 1), key, p.KeySet, fp.Text, keyFile != "")
	}()
	return s, nil
}

// pollSleep waits between device-token polls (a test shortens it).
var pollSleep = time.Sleep

// finishSignIn polls the approval, uploads the server key once, activates it and stores the credential. byWeb: the
// person uploads the server key file in the console, so this does not upload; it polls the activation until the
// upload has landed (409 until the stored key's size and CRC32C match).
func (c *Client) finishSignIn(deviceCode string, interval int, key []byte, keySet, fp string, byWeb bool) (err error) {
	defer setupBusy(&err)
	var tok struct {
		Status     string    `json:"status"`
		Credential string    `json:"credential"`
		KeyID      string    `json:"keyId"`
		UploadURL  string    `json:"uploadUrl"`
		Multipart  *keyParts `json:"multipart"`
	}
	for deadline := time.Now().Add(15 * time.Minute); ; {
		if time.Now().After(deadline) {
			return errors.New("the approval was not given within 15 minutes; run setup again")
		}
		c.mu.Lock()
		b, hdr, err := c.call(context.Background(), SmallTimeout, "POST", "/api/device/token", []byte(`{"deviceCode":`+strconv.Quote(deviceCode)+`}`),
			map[string]string{"Content-Type": "application/json"}, "")
		c.mu.Unlock()
		wait := time.Duration(interval) * time.Second
		var ae *apiErr
		switch {
		case errors.As(err, &ae) && ae.Code == 403:
			return errors.New("the computer was not approved in the browser")
		case errors.As(err, &ae) && ae.Code == 400 && ae.Msg == "slow_down": // RFC 8628: 5 s more from now on
			interval += 5
			wait = time.Duration(interval) * time.Second
		case errors.As(err, &ae) && ae.Code == 429: // the server's per-IP limit: wait as told
			wait = max(wait, retryAfter(hdr, 0))
		case err != nil:
			return fmt.Errorf("sign-in: %w", err)
		default:
			if err := json.Unmarshal(b, &tok); err != nil {
				return fmt.Errorf("sign-in: %w", err)
			}
		}
		if tok.Credential != "" {
			break
		}
		pollSleep(wait)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	defer c.save(fKey, fPins, fTLS, fOrg)
	if err := c.ks.SetCredential(tok.Credential); err != nil {
		return fmt.Errorf("storing the credential in %s: %w", c.ks.Where(), err)
	}
	c.st.Key = &Registration{ID: tok.KeyID, Fingerprint: fp, Server: c.cfg.APIURL, KeySet: keySet, Bytes: len(key)}
	if byWeb {
		c.save(fKey)
		c.mu.Unlock()
		allow, err := c.awaitUpload(tok.KeyID, tok.Credential, interval)
		c.mu.Lock()
		c.reload()
		if err != nil {
			return err
		}
		if allow != nil {
			c.seeOrg(*allow)
		}
		if c.st.Key != nil && c.st.Key.ID == tok.KeyID {
			c.st.Key.RegisteredAt = time.Now().UTC().Truncate(time.Second)
		}
		return nil
	}
	if err := c.putKey(context.Background(), tok.UploadURL, tok.Multipart, key); err != nil {
		return fmt.Errorf("uploading the server key: %w", err)
	}
	var rd keyReady
	if err := c.postJSON("/api/keys/"+tok.KeyID+"/ready", map[string]any{}, &rd, tok.Credential); err != nil {
		return fmt.Errorf("activating the key: %w", err)
	}
	if rd.AllowSendAnyway != nil {
		c.seeOrg(*rd.AllowSendAnyway)
	}
	c.st.Key.RegisteredAt = time.Now().UTC().Truncate(time.Second)
	return nil
}

// putSingle PUTs the server key to its single upload link (c.mu held), reporting the bytes to prog (nil: none).
func (c *Client) putSingle(ctx context.Context, uploadURL string, key []byte, prog *progress) error {
	_, _, err := c.callP(ctx, sized(UploadBase, len(key)), "PUT", uploadURL, key, map[string]string{"Content-Type": "application/octet-stream"}, "", prog)
	return err
}

// KeyMissing is the check of a 409 that says the server does not hold this key's server key bytes (PROTOCOL.md
// "Errors and retries"): the client uploads the same server key again (reuploadKey) and re-sends the request once.
const KeyMissing = "key_missing"

// KeySettle: after a re-upload, the waits before each re-send of the request while the server still answers
// key_missing (the uploaded key becomes usable within seconds); then the request fails. 8 s in all.
var KeySettle = []time.Duration{0, 3 * time.Second, 5 * time.Second}

// isKeyMissing: err is the server's 409 key_missing.
func isKeyMissing(err error) bool {
	var ae *apiErr
	return errors.As(err, &ae) && ae.Code == 409 && ae.Check == KeyMissing
}

// reuploadKey answers a 409 key_missing: POST /api/keys/{id}/upload (an upload link for the key's same object and
// size, given only while the server really lacks it), a PUT of the server key derived again from the device key
// (deterministic: byte for byte the one set up, so the same size and CRC32C), then /ready, which checks it. The
// device key never leaves this computer; no new key id, no browser approval. A 409 key_present (the server has it
// again) is no error: the caller just re-sends.
func (c *Client) reuploadKey(ctx context.Context, cred string) error {
	reg := c.st.Key
	if reg == nil {
		return ErrNotSetUp
	}
	sk, _, _, err := c.loadKey() // a fresh copy: encryption has drawn from the other one's stream
	if err != nil {
		return err
	}
	defer sk.Wipe()
	p, err := c.plan(ctx)
	if err != nil {
		return err
	}
	if p.KeySet != reg.KeySet {
		return fmt.Errorf("the server's key plan changed (key set %s, this key was made for %s): run setup again", p.KeySet, reg.KeySet)
	}
	key, err := serverKey(sk, &devkey.Plan{Preset: p.Preset, KeySet: p.KeySet, RotLevels: p.RotLevels, RelinTop: p.RelinTop, Order: p.Order})
	if err != nil {
		return err
	}
	if reg.Bytes != 0 && len(key) != reg.Bytes {
		return fmt.Errorf("the server key derived again is %d bytes, not the %d set up: run reset and setup", len(key), reg.Bytes)
	}
	var up struct {
		UploadURL string    `json:"uploadUrl"`
		Multipart *keyParts `json:"multipart"`
	}
	var ae *apiErr
	if err := c.postJSON("/api/keys/"+reg.ID+"/upload", map[string]any{}, &up, cred); errors.As(err, &ae) && ae.Code == 409 && ae.Check == "key_present" {
		return nil
	} else if err != nil {
		return err
	}
	if err := c.putKey(ctx, up.UploadURL, up.Multipart, key); err != nil {
		return fmt.Errorf("uploading the server key: %w", err)
	}
	var rd keyReady
	if err := c.postJSON("/api/keys/"+reg.ID+"/ready", map[string]any{}, &rd, cred); err != nil {
		return fmt.Errorf("activating the key: %w", err)
	}
	if rd.AllowSendAnyway != nil {
		c.seeOrg(*rd.AllowSendAnyway)
	}
	return nil
}

// keyReady is POST /api/keys/{id}/ready's answer (the fields the client reads): the org's "allow send anyway" setting
// (nil from a server that does not say).
type keyReady struct {
	AllowSendAnyway *bool `json:"allowSendAnyway"`
}

// awaitUpload polls POST /api/keys/{id}/ready until the server key uploaded in the console is active (15 minutes) ->
// the org's "allow send anyway" setting as answered (nil: not said).
func (c *Client) awaitUpload(keyID, cred string, interval int) (*bool, error) {
	for deadline := time.Now().Add(15 * time.Minute); ; {
		var rd keyReady
		c.mu.Lock() // c.call keeps the TLS record and pins (as the device-token poll does)
		err := c.postJSON("/api/keys/"+keyID+"/ready", map[string]any{}, &rd, cred)
		c.mu.Unlock()
		var ae *apiErr
		switch {
		case err == nil:
			return rd.AllowSendAnyway, nil
		case errors.As(err, &ae) && ae.Code == 409: // not uploaded yet (or not that file): keep waiting
		default:
			return nil, fmt.Errorf("activating the key: %w", err)
		}
		if time.Now().After(deadline) {
			return nil, errors.New("the server key was not uploaded within 15 minutes; run setup again")
		}
		pollSleep(time.Duration(interval) * time.Second)
	}
}

// ---------------------------------------------------------------------------------------------------- decisions

// ready returns the credential of the active key, or why there is none.
func (c *Client) ready() (string, error) {
	if s := c.signin; s != nil {
		select {
		case <-s.done:
		default:
			return "", fmt.Errorf("%w: open %s and approve code %s", ErrSigningIn, s.URL, s.UserCode)
		}
	}
	cred, err := c.ks.Credential()
	if err != nil {
		return "", err
	}
	if cred == "" || c.st.Key == nil || c.st.Key.RegisteredAt.IsZero() || c.st.Key.Server != c.cfg.APIURL {
		return "", fmt.Errorf("%w to %s: run setup (it opens the browser to approve)", ErrNotSignedIn, or(c.cfg.APIURL, "a server"))
	}
	return cred, nil
}

// Round2 is x rounded to 2 decimals (and -0 made 0): every decrypted value is rounded this way before it is used (Decide). The low bits of a
// raw CKKS decryption carry its noise, and a pasted result plus the public server keys could leak the secret
// (Li-Micciancio, IND-CPA-D); 2 decimals keep the answer and drop the noise bits.
func Round2(x float64) float64 {
	return math.Round(x*100)/100 + 0
}

// encrypt on the plan's layout: each state's plaintext (bare text, stateBytes) -> its own 256-byte
// windows, back to back (ckks.TraceWindows) -> each window's ciphertexts (hb-digit-v1: two, digits A then B,
// ckks.DigitPlace) at the plan's input level, with fresh OS randomness per request,
// sent as the subset of c0 (2^-traceK of it). Nothing model-shaped on the client. -> payload, each text's windows
// (the wire's k and scans count ciphertexts).
func (c *Client) encrypt(sk *ckks.SecretKey, m *Plan, texts [][]byte) ([]byte, []int, error) {
	in, err := encodeInput(sk.P, m, texts)
	if err != nil {
		return nil, nil, err
	}
	r := ckks.NewRand()
	defer clear(r.Master)
	seeds, arrs := sk.EncryptInput(r, in.encs, m.InLevel, in.k, nil) // all cores; same bytes as EncryptCoeffs + Payload
	return sk.P.InputPayload(m.Layout, len(arrs), in.wire, seeds, arrs, m.InLevel, m.InScale, in.k), in.scans, nil
}

// input is a request's texts placed and encoded (encodeInput), ready to encrypt: encs per ciphertext, scans the
// windows per text, wire the scans as the wire counts them (ciphertexts), k the subset.
type input struct {
	encs        [][]int64
	scans, wire []int
	k           int
}

// encodeInput is encrypt up to the encryption: the windows (ckks.TraceWindows), placed on the plan's layout and
// encoded at its input scale, in parallel.
func encodeInput(p *ckks.Params, m *Plan, texts [][]byte) (*input, error) {
	scans, wins, err := ckks.TraceWindows(texts)
	if err != nil {
		return nil, err
	}
	k := traceK(p)
	vs, err := placeWindows(m.Layout, wins, p.Slots, k)
	if err != nil {
		return nil, err
	}
	encs := make([][]int64, len(vs))
	errs := make([]error, len(vs))
	var wg sync.WaitGroup
	for i, v := range vs { // the encodings in parallel (each its own FFT)
		wg.Add(1)
		go func() {
			defer wg.Done()
			cv := make([]complex128, len(v))
			for j, f := range v {
				cv[j] = complex(f, 0)
			}
			encs[i], errs[i] = p.EncodeCoeffs(cv, m.InScale)
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	wire := slices.Clone(scans) // the wire's scans and k count ciphertexts: 2 a window on hb-digit-v1
	for i := range wire {
		wire[i] *= ctsPerWindow(m.Layout)
	}
	return &input{encs, scans, wire, k}, nil
}

// ParityText is the text `underseal check --plan` sends through PlaintextParity: plain words, JSON's escaped
// characters (quote, backslash, newline, tab, a control character), several UTF-8 widths, over one window.
var ParityText = "Parity: \"quoted\" \\ back\\slash\nnew line\ttab \x01 é ü 中文 🙂 " + strings.Repeat("plain words ", 20)

// PlaintextParity is the client -> server plaintext check: the text state {"text": text} goes through this client's state encoding (stateBytes) and encryption on
// plan's preset and layout, with a throwaway key; the payload is then opened from its wire bytes as the server sees
// them (ckks.OpenInput) and unplaced (DigitUnplace). Its bytes must be exactly the text's UTF-8 bytes,
// then zero padding to the window. A plan without in_level / in_scale is checked at level 1
// and scale 2^30: the bytes do not depend on them. -> the windows checked.
func PlaintextParity(plan *Plan, text string) (int, error) {
	plain, _, err := stateBytes(map[string]string{"text": text})
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(plain, []byte(text)) {
		return 0, fmt.Errorf("plaintext parity: a text state encodes as %d bytes, not its text's %d (a wrapper?)", len(plain), len(text))
	}
	return parityOf(plan, plain, text)
}

// parityOf encrypts plain on plan with a throwaway key, opens the payload as the server sees it and checks the bytes
// read back are text's, then zero padding.
func parityOf(plan *Plan, plain []byte, text string) (int, error) {
	p, err := ckks.Preset(plan.Preset)
	if err != nil {
		return 0, err
	}
	pl := *plan
	if pl.InLevel < 1 {
		pl.InLevel = 1
	}
	if pl.InScale == 0 {
		pl.InScale = 1 << 30
	}
	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		return 0, err
	}
	sk := ckks.Keygen(p, master)
	defer sk.Wipe()
	pay, scans, err := (&Client{}).encrypt(sk, &pl, [][]byte{plain})
	if err != nil {
		return 0, err
	}
	k := traceK(p)
	vals, err := sk.OpenInput(pay, k)
	if err != nil {
		return 0, err
	}
	per := ctsPerWindow(pl.Layout)
	if len(vals) != scans[0]*per {
		return 0, fmt.Errorf("plaintext parity: %d ciphertexts for %d windows", len(vals), scans[0])
	}
	var got []byte
	for i := 0; i < len(vals); i += per {
		w, _, err := ckks.DigitUnplace(vals[i], vals[i+1], p.Slots, k)
		if err != nil {
			return 0, fmt.Errorf("plaintext parity: window %d: %w", i/per, err)
		}
		got = append(got, w...)
	}
	if !bytes.Equal(got[:min(len(got), len(text))], []byte(text)) || len(bytes.Trim(got[len(text):], "\x00")) != 0 {
		return 0, fmt.Errorf("plaintext parity: the server would read %q..., not the text's bytes %q...", got[:min(len(got), 32)], text[:min(len(text), 32)])
	}
	return scans[0], nil
}

// ctsPerWindow is the ciphertexts one 256-byte window takes on a layout: 2 on hb-digit-v1 (digits A, B), else 1.
func ctsPerWindow(layout string) int {
	if layout == ckks.DigitLayout {
		return 2
	}
	return 1
}

// placeWindows is each window's slot vectors in wire order: hb-digit-v1 two (A, then B: DigitPlace).
func placeWindows(layout string, wins [][]byte, slots, k int) ([][]float64, error) {
	var vs [][]float64
	for _, w := range wins {
		switch layout {
		case ckks.DigitLayout:
			a, b, err := ckks.DigitPlace(w, slots, k)
			if err != nil {
				return nil, err
			}
			vs = append(vs, a, b)
		default:
			return nil, fmt.Errorf("layout %s: this client speaks %s (update the client)", layout, strings.Join(PayloadLayouts, " or "))
		}
	}
	return vs, nil
}

// Status is what status and /underseal show.
type Status struct {
	SetUp       bool           `json:"set_up"`
	Image       string         `json:"image,omitempty"`
	Fingerprint string         `json:"fingerprint,omitempty"`
	KeyLives    string         `json:"key_lives"`
	KeyStore    string         `json:"key_store"`
	Created     *time.Time     `json:"created,omitempty"`
	Registered  *Registration  `json:"registered,omitempty"`
	SignIn      string         `json:"sign_in"`
	RollOut     string         `json:"roll_out,omitempty"` // the last managed roll out join
	Preset      map[string]any `json:"preset"`
	LastTLS     *TLSSeen       `json:"last_tls,omitempty"`
	APIURL      string         `json:"api_url"`
	QuestionKey string         `json:"question_key_sha256,omitempty"`
	Alert       *KeyChange     `json:"key_change_alert,omitempty"`
	Problem     string         `json:"problem,omitempty"` // the key cannot be read right now (not a key change)
	Version     string         `json:"client_version"`
	Device      string         `json:"device_name"`
	ConfigDir   string         `json:"config_dir"`
}

// Ready: this computer can send a request now: set up, signed in, no key-change alert and the key readable.
func (s *Status) Ready() bool {
	return s.SetUp && strings.HasPrefix(s.SignIn, "signed in") && s.Alert == nil && s.Problem == ""
}

// PresetInfo is the device key's parameters (facts only; no security claim is computed here).
func PresetInfo() map[string]any {
	p, _ := ckks.Preset(DevicePreset)
	logq := 0
	for _, q := range p.Primes {
		logq += bits.Len64(q)
	}
	return map[string]any{"name": DevicePreset, "scheme": "CKKS (RLWE)", "ring_dimension": p.N, "log2_QP_bits": logq,
		"secret": "ternary", "error_sigma": 3.2, "response_key": fmt.Sprintf("RLWE, dimension %d, modulus 2^%d", p.OutDim(), ckks.OutBits),
		"question_layer": "HPKE MLKEM1024-P384 (hybrid) / HKDF-SHA384 / AES-256-GCM", "transport": "TLS 1.3, " + pqc.GroupNames + " (post-quantum hybrids only)"}
}

// Status reads the key (to verify the image) without sending anything.
// lastTLS is st.LastTLS read under tlsMu.
func (c *Client) lastTLS() *TLSSeen {
	c.tlsMu.Lock()
	defer c.tlsMu.Unlock()
	return c.st.LastTLS
}

func (c *Client) Status() *Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload() // another process may have changed it
	s := &Status{KeyStore: c.ks.Kind(), KeyLives: c.ks.Where(), Preset: PresetInfo(), LastTLS: c.lastTLS(), APIURL: c.cfg.APIURL,
		Version: Version, Device: c.cfg.DeviceName, ConfigDir: c.Dir, Registered: c.st.Key}
	if _, err := c.ready(); err != nil {
		s.SignIn = err.Error()
	} else {
		s.SignIn = "signed in (key " + c.st.Key.ID + ")"
	}
	if c.cfg.APIURL != "" {
		s.QuestionKey = c.st.QuestionKey[c.cfg.APIURL]
	}
	s.RollOut = c.enrollStatus()
	if c.st.Device == nil {
		return s
	}
	s.SetUp, s.Created = true, &c.st.Device.Created
	_, fp, alert, err := c.loadKey()
	s.Alert = alert
	if err == nil {
		s.Image, s.Fingerprint = fp.Image, fp.Text
	} else if alert == nil {
		s.Problem = err.Error() // e.g. the keychain is locked: not a key change
	}
	return s
}

// Text renders a status for a terminal or a chat.
func (s *Status) Text() string {
	var b strings.Builder
	if !s.SetUp {
		b.WriteString("Underseal is not set up on this device. Run setup: it shows the key image and asks once.\n")
	} else {
		if s.Image != "" {
			b.WriteString(s.Image + "\n" + s.Fingerprint + "\n\n")
		}
		fmt.Fprintf(&b, "Key lives in: %s\nCreated: %s\n", s.KeyLives, s.Created.Format(time.RFC3339))
	}
	if s.Alert != nil {
		b.WriteString("\nKEY CHANGE ALERT: " + s.Alert.Reason + "\n")
		if s.Alert.Images != "" {
			b.WriteString(s.Alert.Images + "\n")
		}
	}
	if s.Problem != "" {
		b.WriteString("\nProblem: " + s.Problem + "\n")
	}
	if r := s.Registered; r != nil && !r.RegisteredAt.IsZero() {
		fmt.Fprintf(&b, "Registered: key %s (key set %s) at %s on %s (%d bytes)\n", r.ID, r.KeySet, r.RegisteredAt.Format(time.RFC3339), r.Server, r.Bytes)
	}
	fmt.Fprintf(&b, "Sign-in: %s\n", s.SignIn)
	if s.RollOut != "" {
		fmt.Fprintf(&b, "Roll out: %s\n", s.RollOut)
	}
	p := s.Preset
	fmt.Fprintf(&b, "Preset: %v, %v, ring dimension %v, log2 QP %v bits, %v secret, sigma %v\n", p["name"], p["scheme"],
		p["ring_dimension"], p["log2_QP_bits"], p["secret"], p["error_sigma"])
	fmt.Fprintf(&b, "Response key: %v\nQuestion layer: %v\nTransport: %v\n", p["response_key"], p["question_layer"], p["transport"])
	if s.LastTLS != nil {
		fmt.Fprintf(&b, "Last request TLS group: %s (%s, %s)\n", s.LastTLS.Group, s.LastTLS.URL, s.LastTLS.At.Format(time.RFC3339))
	} else {
		b.WriteString("Last request TLS group: no request yet\n")
	}
	fmt.Fprintf(&b, "API: %s\nClient %s, device %q, config %s\n", or(s.APIURL, "not configured"), s.Version, s.Device, s.ConfigDir)
	return b.String()
}

func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

// Version is the release version. It must equal plugin.json's and the .mcpb manifest's (TestVersionOneSource);
// tools/build.sh stamps plugin.json's with -ldflags -X as well.
var Version = "1.0.0"

// Commit is the short commit the binary was built from, stamped by tools/build.sh (-ldflags -X); "" in a plain
// `go build`.
var Commit = ""

// VersionLine is what `underseal version` prints: "underseal 1.0.0 (4ce0b1b)", or "underseal 1.0.0" without a stamp.
func VersionLine() string {
	if Commit == "" {
		return "underseal " + Version
	}
	return "underseal " + Version + " (" + Commit + ")"
}
