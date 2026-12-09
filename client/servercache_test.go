package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"underseal.dev/client/internal/ckks"
	"underseal.dev/client/internal/devkey"
	"underseal.dev/client/internal/keyimage"
)

// The other tests change the stub's plan between requests: they run with no cache (every request fetches). No test
// waits in real time: retry backoff and polls return at once (a test that checks the waits records them), and the
// device key and server key, the same vector seed in every test, are built once per run (memoKeys).
func TestMain(m *testing.M) {
	ServerCacheTTL = 0
	sleep, pollSleep = noWait, noPoll
	memoKeys()
	os.Exit(m.Run())
}

// noWait and noPoll are the tests' sleep and pollSleep: no real wait (a cancelled context still ends a retry).
func noWait(ctx context.Context, _ time.Duration) error { return ctx.Err() }
func noPoll(time.Duration)                              {}

// memoKeys makes deviceKey and serverKey build each key once per seed (and per plan) and hand out copies: the
// fingerprint is kept, the secret is made again from the seed (cheap; callers wipe theirs), the server key is copied.
func memoKeys() {
	var mu sync.Mutex
	fps, keys := map[string]keyimage.Fingerprint{}, map[string][]byte{}
	derive, build := deviceKey, serverKey
	deviceKey = func(master []byte) (*ckks.SecretKey, keyimage.Fingerprint, error) {
		mu.Lock()
		fp, ok := fps[string(master)]
		mu.Unlock()
		if !ok {
			sk, fp, err := derive(master)
			if err != nil {
				return nil, fp, err
			}
			mu.Lock()
			fps[string(master)] = fp
			mu.Unlock()
			return sk, fp, nil
		}
		sk, err := devkey.Secret(master)
		return sk, fp, err
	}
	serverKey = func(sk *ckks.SecretKey, p *devkey.Plan) ([]byte, error) {
		pj, _ := json.Marshal(p)
		id := sk.KeyID + "\x00" + string(pj)
		mu.Lock()
		b, ok := keys[id]
		mu.Unlock()
		if !ok {
			var err error
			if b, err = build(sk, p); err != nil {
				return nil, err
			}
			mu.Lock()
			keys[id] = b
			mu.Unlock()
		}
		return bytes.Clone(b), nil
	}
}

// TestServerCache: a request after sign-in makes no GET (the plan and question key come from server.json); a request
// the server refuses as made for another plan is fetched again, encrypted again and sent once more; an old cache is
// fetched again.
func TestServerCache(t *testing.T) {
	ServerCacheTTL = time.Hour
	defer func() { ServerCacheTTL = 0 }()
	s, c := ready(t)
	ctx := context.Background()
	gets, n := s.gets.Load(), len(s.reqIDs)
	if _, _, err := c.Decide(ctx, "", txt("I was charged twice"), billing); err != nil {
		t.Fatal(err)
	}
	if s.gets.Load() != gets || len(s.reqIDs) != n+1 {
		t.Fatalf("a cached request made %d GETs, %d POSTs", int(s.gets.Load()-gets), len(s.reqIDs)-n)
	}
	// a plan change: the server refuses the cached layout once (not charged), the client fetches and sends again
	s.fail, s.failMsg, s.failCheck, s.failOnce = 400, `req_layout: "hb-digit-v1", the plan's is "hb-digit-v2"`, "req_layout", true
	gets, n = s.gets.Load(), len(s.reqIDs)
	if _, _, err := c.Decide(ctx, "", txt("another text"), billing); err != nil {
		t.Fatal("after a stale refusal:", err)
	}
	if s.gets.Load() != gets+2 || len(s.reqIDs) != n+2 || s.reqIDs[n] == s.reqIDs[n+1] {
		t.Fatalf("stale refusal: %d GETs, %d POSTs (ids %v)", int(s.gets.Load()-gets), len(s.reqIDs)-n, s.reqIDs[n:])
	}
	// refused again after a fresh fetch: said, not looped
	s.fail, s.failMsg, s.failCheck = 400, `req_layout: "x"`, "req_layout"
	n = len(s.reqIDs)
	if _, _, err := c.Decide(ctx, "", txt("a third text"), billing); err == nil || len(s.reqIDs) != n+2 {
		t.Fatalf("refused twice: %v, %d POSTs", err, len(s.reqIDs)-n)
	}
	s.fail = 0
	// an old cache is fetched again
	ServerCacheTTL = 0
	gets = s.gets.Load()
	if _, _, err := c.Decide(ctx, "", txt("a fourth text"), billing); err != nil || s.gets.Load() != gets+2 {
		t.Fatalf("old cache: %v, %d GETs", err, int(s.gets.Load()-gets))
	}
}

// TestEmptyState: an empty or whitespace-only text is refused before anything is sent.
func TestEmptyState(t *testing.T) {
	s, c := ready(t)
	n := len(s.reqIDs)
	for _, st := range []any{txt(""), txt(" \n\t "), "", map[string]string{"body": " "}} {
		if _, _, err := c.Decide(context.Background(), "", st, billing); !errors.Is(err, ErrEmpty) {
			t.Errorf("%v: %v", st, err)
		}
	}
	if len(s.reqIDs) != n {
		t.Fatal("an empty text was sent")
	}
}
