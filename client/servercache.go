package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The server cache: GET /api/plan and GET /api/question_key are public and change only on a roll, so a request reads
// them from <dir>/server.json and makes no GET before its POST (one round trip a request). The cache is refreshed by
// setup, `check`, a request when it is older than ServerCacheTTL (both GETs in parallel), and once when the server
// refuses a request as made for another plan or question key (staleRefusal): then both are fetched again, the request
// is encrypted again and sent once more, with nothing extra printed.

// ServerCacheFile is the cache's file in the config dir (public data only: the plan and the question public key).
const ServerCacheFile = "server.json"

// ServerCacheTTL: a cache older than this is fetched again before a request.
var ServerCacheTTL = 24 * time.Hour

type serverCache struct {
	API         string          `json:"api_url"`
	Plan        json.RawMessage `json:"plan"`
	QuestionKey []byte          `json:"question_key"`
	Fetched     time.Time       `json:"fetched"`
}

func (c *Client) readServerCache() (*Plan, []byte, bool) {
	b, err := os.ReadFile(filepath.Join(c.Dir, ServerCacheFile))
	if err != nil {
		return nil, nil, false
	}
	var sc serverCache
	if json.Unmarshal(b, &sc) != nil || sc.API != c.cfg.APIURL || time.Since(sc.Fetched) > ServerCacheTTL || sc.Fetched.After(time.Now().Add(time.Minute)) {
		return nil, nil, false
	}
	p, err := AcceptPlan(sc.Plan)
	if err != nil {
		return nil, nil, false
	}
	if _, err := c.checkQuestionKey(sc.QuestionKey); err != nil {
		return nil, nil, false
	}
	return p, sc.QuestionKey, true
}

// fetchServer gets the plan and the question key (both GETs at once) and caches them.
func (c *Client) fetchServer(ctx context.Context) (*Plan, []byte, error) {
	var (
		wg      sync.WaitGroup
		raw, qk []byte
		perr    error
		qerr    error
	)
	wg.Add(2)
	go func() { defer wg.Done(); raw, perr = c.PlanJSON(ctx) }()
	go func() { defer wg.Done(); qk, qerr = c.fetchQuestionKey(ctx) }()
	wg.Wait()
	if err := errors.Join(qerr, perr); err != nil {
		return nil, nil, err
	}
	p, err := AcceptPlan(raw)
	if err != nil {
		return nil, nil, err
	}
	b, _ := json.Marshal(serverCache{c.cfg.APIURL, raw, qk, time.Now().UTC()})
	if f, err := os.CreateTemp(c.Dir, ".server-*.tmp"); err == nil { // a cache: a failed write only costs the GETs next time
		_, werr := f.Write(b)
		if f.Close() != nil || werr != nil || os.Rename(f.Name(), filepath.Join(c.Dir, ServerCacheFile)) != nil {
			os.Remove(f.Name())
		}
	}
	return p, qk, nil
}

// server is a request's plan and question key: the cache (cached true, no network) unless fresh or it is missing or
// old, else fetched.
func (c *Client) server(ctx context.Context, fresh bool) (p *Plan, qk []byte, cached bool, err error) {
	if !fresh {
		if p, qk, ok := c.readServerCache(); ok {
			return p, qk, true, nil
		}
	}
	p, qk, err = c.fetchServer(ctx)
	return p, qk, false, err
}

// staleRefusal: the server refused the request as made for another plan or question key (a roll since the cache was
// fetched): a payload format check, the window cap, or a sealed body that does not open. Nothing is charged for these.
func staleRefusal(err error) bool {
	var ae *apiErr
	if !errors.As(err, &ae) {
		return false
	}
	switch {
	case ae.Code == 413:
		return true
	case ae.Code == 400 && strings.HasPrefix(ae.Check, "req_") && ae.Check != "req_question":
		return true
	case ae.Code == 400 && strings.Contains(ae.Msg, "sealed to another key"):
		return true
	}
	return false
}

// Start is when this process started (the client package's init: before main); --timing counts from it.
var Start = time.Now()

// SetTiming writes each phase of a request to w as it ends (`--timing`): ms since Start and ms since the last phase.
// nil: off.
func (c *Client) SetTiming(w io.Writer) {
	c.timing, c.lastPhase = w, Start
	c.phase("start (exec to here: runtime, config, state)")
}

func (c *Client) phase(name string) { c.phaseAt(time.Now(), name) }

// phaseAt is phase for a mark taken earlier (at, not before the last phase printed).
func (c *Client) phaseAt(now time.Time, name string) {
	if c.timing == nil {
		return
	}
	fmt.Fprintf(c.timing, "timing %8.1f ms %+8.1f ms  %s\n", float64(now.Sub(Start).Microseconds())/1000,
		float64(now.Sub(c.lastPhase).Microseconds())/1000, name)
	c.lastPhase = now
}
