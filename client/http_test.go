package client

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"underseal.dev/client/internal/keystore/keystoretest"
)

// TestOneHTTPClient: requests reuse one connection (one handshake), and carry no cookies: session affinity is
// off, so a cookie the server sets is not sent back.
func TestOneHTTPClient(t *testing.T) {
	var conns, withCookie atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Cookies()) > 0 {
			withCookie.Add(1)
		}
		http.SetCookie(w, &http.Cookie{Name: "affinity", Value: "inst-7", Path: "/"})
		w.Write([]byte(`{}`))
	}))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	c, err := Open(t.TempDir(), Options{Keyring: &keystoretest.Mem{}, NoBrowser: true,
		RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, _, err := c.call(context.Background(), SmallTimeout, "GET", "/api/plan", nil, nil, ""); err != nil {
			t.Fatal(err)
		}
	}
	if withCookie.Load() != 0 {
		t.Fatalf("requests carrying a cookie: %d, want 0", withCookie.Load())
	}
	if conns.Load() != 1 {
		t.Fatalf("connections (handshakes): %d, want 1", conns.Load())
	}
}

// TestCAFileLoopbackOnly: a custom root CA is refused for an API off this computer.
func TestCAFileLoopbackOnly(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), 0o600)
	for _, tc := range []struct {
		api string
		ok  bool
	}{{"https://api.underseal.io", false}, {"https://127.0.0.1:8443", true}} {
		c := &Client{cfg: Config{APIURL: tc.api, CAFile: ca}}
		_, err := c.roots()
		refused := err != nil && strings.Contains(err.Error(), "only used with an API on this computer")
		if refused == tc.ok {
			t.Errorf("%s: err %v", tc.api, err)
		}
	}
}

// tlsAPI: a client against handler h over PQ TLS.
func tlsAPI(t *testing.T, h http.HandlerFunc) *Client {
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	c, err := Open(t.TempDir(), Options{Keyring: &keystoretest.Mem{}, NoBrowser: true,
		RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSleepCtx: the real wait between attempts (the other tests replace it) waits its time, or ends with the context.
func TestSleepCtx(t *testing.T) {
	if t0 := time.Now(); sleepCtx(context.Background(), 20*time.Millisecond) != nil || time.Since(t0) < 20*time.Millisecond {
		t.Fatal("waited less than asked")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if t0 := time.Now(); !errors.Is(sleepCtx(ctx, time.Hour), context.Canceled) || time.Since(t0) > time.Second {
		t.Fatal("a cancelled wait did not end at once")
	}
}

// TestRetry: a repeatable request (a GET here; a POST is TestRetryPost) is retried on 429/502/503/504 and a
// dropped connection, with the same request id, waiting Retry-After capped at 30 s (else 1 s, 2 s); other answers and exhausted retries end it.
func TestRetry(t *testing.T) {
	type step struct {
		code  int    // 0: drop the connection
		after string // Retry-After
	}
	cases := []struct {
		name  string
		steps []step
		ok    bool
		waits []time.Duration
	}{
		{"busy then dropped then ok", []step{{503, "3600"}, {0, ""}, {200, ""}}, true, []time.Duration{30 * time.Second}}, // net/http re-sends a GET dropped on a reused connection itself
		{"429 waits as told", []step{{429, "7"}, {200, ""}}, true, []time.Duration{7 * time.Second}},
		{"gateway errors without Retry-After back off", []step{{502, ""}, {504, ""}, {200, ""}}, true, []time.Duration{time.Second, 2 * time.Second}},
		{"a restarting server is waited out", []step{{503, ""}, {503, ""}, {503, ""}, {200, ""}}, true, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}},
		{"retries run out", []step{{503, ""}, {503, ""}, {503, ""}, {503, ""}, {503, ""}, {503, ""}, {200, ""}}, false,
			[]time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second}},
		{"a client error is final", []step{{400, ""}, {200, ""}}, false, nil},
		{"an internal error is final", []step{{500, ""}, {200, ""}}, false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			var ids []string
			c := tlsAPI(t, func(w http.ResponseWriter, r *http.Request) {
				io.ReadAll(r.Body)
				ids = append(ids, r.Header.Get("X-Underseal-Req"))
				st := tc.steps[n.Add(1)-1]
				if st.code == 0 {
					conn, _, _ := w.(http.Hijacker).Hijack()
					conn.Close()
					return
				}
				if st.after != "" {
					w.Header().Set("Retry-After", st.after)
				}
				w.WriteHeader(st.code)
				w.Write([]byte(`{"error":"x"}`))
			})
			var waits []time.Duration
			sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
			defer func() { sleep = noWait }()
			_, _, err := c.retry(context.Background(), SmallTimeout, "GET", "/api/plan", nil, map[string]string{"X-Underseal-Req": "r1"}, "")
			if (err == nil) != tc.ok || !slices.Equal(waits, tc.waits) {
				t.Fatalf("err %v waits %v; want ok=%v waits %v", err, waits, tc.ok, tc.waits)
			}
			for _, id := range ids {
				if id != "r1" {
					t.Fatalf("request ids %v: a retry must keep the id", ids)
				}
			}
		})
	}
}

// TestBusyWords: a gateway's 503 page ("upstream connect error ...") never reaches the person: the
// plan fetch waits it out (GETs: 5 more tries), then says the server is restarting or busy; in setup, the one plain
// sentence that says to run setup again.
func TestBusyWords(t *testing.T) {
	var n atomic.Int32
	c := tlsAPI(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(503)
		w.Write([]byte("upstream connect error or disconnect/reset before headers. reset reason: connection failure"))
	})
	sleep = func(context.Context, time.Duration) error { return nil }
	defer func() { sleep = noWait }()
	_, err := c.plan(context.Background())
	if err == nil || n.Load() != 1+GetRetries || err.Error() != "key plan: the server is restarting or busy (HTTP 503)" {
		t.Fatalf("plan: %v after %d tries", err, n.Load())
	}
	if why, _ := FailReason(err); why != "the server is restarting or busy" {
		t.Fatalf("hook: %q", why)
	}
	setupBusy(&err) // as each setup step's deferred call does
	var be *BusyErr
	if !errors.As(err, &be) || err.Error() != "The server is restarting or busy. Run setup again in a minute." {
		t.Fatalf("setup: %v", err)
	}
}

// bigBody: more than the connection buffers hold, so a server that answers without reading it stops the upload
// before it is all through.
var bigBody = make([]byte, 32<<20)

// TestRetryPost: a POST whose body went through is never sent
// again. No usable answer to it (a drop, a timeout, a 5xx) ends as a lost answer that names the request and says it
// may have been charged; another answer (a 402) is final as it is. A refused connection, a 429 (never run), or a 503
// before the body was taken, is sent again with the same request id; a 402 after that names the request too.
func TestRetryPost(t *testing.T) {
	const hang = -1
	for _, tc := range []struct {
		name  string
		codes []int // 0: drop the connection after reading the body; hang: read it and never answer
		early bool  // the first attempt answers without reading the body
		tries int
		lost  bool
		ok    bool
	}{
		{"dropped after the body", []int{0, 200}, false, 1, true, false},
		{"timed out after the body", []int{hang, 200}, false, 1, true, false},
		{"gateway 503 after the body", []int{503, 200}, false, 1, true, false},
		{"504 after the body", []int{504, 200}, false, 1, true, false},
		{"500 after the body", []int{500, 200}, false, 1, true, false},
		{"429 after the body is retried", []int{429, 200}, false, 2, false, true},
		{"402 at once", []int{402}, false, 1, false, false},
		{"503 before the body, then ok", []int{503, 200}, true, 2, false, true},
		{"503 before the body, then 402", []int{503, 402}, true, 2, true, false},
		{"503 before the body, then 400", []int{503, 400}, true, 2, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			var idMu sync.Mutex // a dropped attempt's handler may still run beside the retry's
			var ids []string
			c := tlsAPI(t, func(w http.ResponseWriter, r *http.Request) {
				i := n.Add(1) - 1
				idMu.Lock()
				ids = append(ids, r.Header.Get("X-Underseal-Req"))
				idMu.Unlock()
				if !(tc.early && i == 0) {
					io.ReadAll(r.Body)
				}
				switch code := tc.codes[i]; code {
				case 0:
					conn, _, _ := w.(http.Hijacker).Hijack()
					conn.Close()
				case hang:
					<-r.Context().Done()
				default:
					w.WriteHeader(code)
					w.Write([]byte(`{"error":"Out of credits."}`))
				}
			})
			sleep = func(context.Context, time.Duration) error { return nil }
			defer func() { sleep = noWait }()
			limit := 2 * time.Second
			if tc.codes[0] == hang {
				limit = time.Second // a real deadline: the 32 MB body takes ~0.2 s on loopback (under -race too)
			}
			_, _, err := c.retry(context.Background(), limit, "POST", "/api/decisions", bigBody, map[string]string{"X-Underseal-Req": "r1"}, "")
			if (err == nil) != tc.ok || int(n.Load()) != tc.tries {
				t.Fatalf("err %v after %d attempt(s); want ok=%v after %d", err, n.Load(), tc.ok, tc.tries)
			}
			idMu.Lock()
			defer idMu.Unlock()
			for _, id := range ids {
				if id != "r1" {
					t.Fatalf("request ids %v: a retry must keep the id", ids)
				}
			}
			id, _, lost := LostAnswer(err)
			if lost != tc.lost || (lost && (id != "r1" || !strings.Contains(err.Error(), "may have answered and charged it"))) {
				t.Fatalf("err %v (lost %v id %q), want lost=%v", err, lost, id, tc.lost)
			}
			if lost {
				if why, _ := FailReason(err); !strings.Contains(why, "r1") || !strings.Contains(why, "may have been charged") {
					t.Fatalf("hook text %q", why)
				}
			}
		})
	}
}

// TestSafetyUnavailable: a 503 with check "safety_unavailable" (the server's safety check could not run; refused
// before any work, not charged), before or after the body, is final: one attempt, never "may have
// been charged", the server's message then "Not charged; safe to resend." in the error and the hook's text.
func TestSafetyUnavailable(t *testing.T) {
	for _, early := range []bool{false, true} {
		var n atomic.Int32
		c := tlsAPI(t, func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1); !early {
				io.ReadAll(r.Body)
			}
			w.WriteHeader(503)
			w.Write([]byte(`{"error":"The safety check is unavailable right now.","check":"safety_unavailable"}`))
		})
		sleep = func(context.Context, time.Duration) error { return nil }
		_, _, err := c.retry(context.Background(), 2*time.Second, "POST", "/api/decisions", bigBody, map[string]string{"X-Underseal-Req": "r1"}, "")
		sleep = noWait
		want := "The safety check is unavailable right now (HTTP 503). Not charged; safe to resend."
		if _, _, lost := LostAnswer(err); err == nil || lost || n.Load() != 1 || err.Error() != want {
			t.Fatalf("early %v: %v (lost %v) after %d attempt(s); want %q after 1", early, err, lost, n.Load(), want)
		}
		why, fix := FailReason(err)
		if why != "The safety check is unavailable right now" || fix != NotCharged || strings.Contains(why+fix, "may have") {
			t.Fatalf("hook text %q / %q", why, fix)
		}
	}
	// a plain 503 (a gateway) after the body stays "may have been charged"
	if e := (&apiErr{Code: 503, Check: "safety"}); e.SafetyUnavailable() {
		t.Fatal("check safety is not safety_unavailable")
	}
}

// TestRetryRefused: a refused connection (nothing sent) is retried, a POST too.
func TestRetryRefused(t *testing.T) {
	c := tlsAPI(t, func(http.ResponseWriter, *http.Request) {})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c.cfg.APIURL = "https://" + ln.Addr().String()
	ln.Close()
	var waits []time.Duration
	sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	defer func() { sleep = noWait }()
	_, _, err = c.retry(context.Background(), 2*time.Second, "POST", "/api/decisions", []byte("body"), map[string]string{"X-Underseal-Req": "r1"}, "")
	if _, _, lost := LostAnswer(err); err == nil || lost || len(waits) != Retries {
		t.Fatalf("err %v (lost %v) waits %v; want %d retries of a refused connection", err, lost, waits, Retries)
	}
}

// TestScoreTimeout: one score attempt is never cut before MinAttempt (100 s).
func TestScoreTimeout(t *testing.T) {
	if MinAttempt < 100*time.Second || scoreTimeout(0) < MinAttempt || scoreTimeout(1<<20) < sized(ScoreBase, 1<<20) {
		t.Fatalf("scoreTimeout(0) %v, MinAttempt %v", scoreTimeout(0), MinAttempt)
	}
}

// TestTimeouts: a hung small call fails at SmallTimeout and is not retried; a cancelled context ends a call
// at once; the score and upload allowances grow with the body.
func TestTimeouts(t *testing.T) {
	var n atomic.Int32
	release := make(chan struct{})
	c := tlsAPI(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	old := SmallTimeout
	SmallTimeout = 200 * time.Millisecond
	defer func() { SmallTimeout = old }()
	t0 := time.Now()
	if _, err := c.plan(context.Background()); !errors.Is(err, context.DeadlineExceeded) || n.Load() != 1 {
		t.Fatalf("hung plan: err %v after %d attempts, want a deadline after 1", err, n.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	if _, _, err := c.retry(ctx, time.Hour, "POST", "/api/decisions", nil, nil, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled score: %v", err)
	}
	if d := time.Since(t0); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
	if up := sized(UploadBase, 125<<20); up < 8*time.Minute || up > 10*time.Minute {
		t.Fatalf("125 MB upload allowance %v", up)
	}
}

// LostAnswer: err is a request that got no answer back after its body went through (lostErr), or a retry refused (402
// or 409) after an earlier attempt of the same request got none: the request id, and how that attempt failed.
func LostAnswer(err error) (reqID, how string, ok bool) {
	var le *lostErr
	if errors.As(err, &le) {
		return le.ReqID, le.Err.Error(), true
	}
	var ae *apiErr
	if errors.As(err, &ae) && ae.Lost != "" {
		return ae.ReqID, ae.Lost, true
	}
	return "", "", false
}
