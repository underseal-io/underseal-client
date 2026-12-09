package client

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"underseal.dev/client/internal/ckks"
	"underseal.dev/client/internal/keystore/keystoretest"
	"underseal.dev/client/internal/pqc"
)

func readJSON(t *testing.T, path string, v any) {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// stub is the product API with canned FHE: /api/plan answers the live preset's public plan (vectors/checks), the
// device flow approves on the second poll, the upload is recorded, and /api/decisions opens the sealed question with
// the vectors' question key and returns a response sealed in the test on dummy scores.
type stub struct {
	t            *testing.T
	url          string
	seed         []byte
	pub          []byte
	manifest     map[string]any
	master       []byte // the client's master seed: responses are sealed under the response key it derives
	response     []byte
	responses    [][]byte // per scan of a grouped request (scan i gets responses[i] when set; else response)
	cost         string   // the server's receipt: meta.usage.cost and X-Underseal-Cost ("" = an older server, none)
	costHdrOnly  bool     // the cost in the header only
	serverKey    []byte
	polls        int
	ready        bool
	byWeb        bool // the server key comes from the console: ready answers 409 until it has landed
	notReady     int  // 409s answered
	puts         int
	revoked      bool
	payload      []byte
	body         []byte // the last /api/decisions body, opened (question + payload)
	question     string
	reqIDs       []string
	scans        []int  // scans each /api/decisions request carried
	busy         int    // answer 429 this many times
	allowSend    string // AllowSendHeader on score answers and allowSendAnyway on ready ("": not said)
	fail         int    // answer /api/decisions with this status ("failMsg")
	failMsg      string
	failCheck    string // the error JSON's "check" (and "question": failQuestion), e.g. 403 "safety"
	failQuestion string
	answerErr    map[string]string // question -> the header's {"error"} for its answer (its array empty)
	drop         bool              // drop /api/decisions's connection without an answer
	hang         chan struct{}     // hold /api/decisions until the client gives up; closed (by the test) to release
	gaveUp       chan struct{}     // receives once a held /api/decisions's request context ends
	arrived      chan struct{}     // receives once a /api/decisions is being held
	sealedSeen   int               // /api/decisions bodies that came sealed and opened
	enroll       *enrollStub       // POST /api/enroll (enroll_test.go)
	failReview   *Review           // the 403's "review" offer (review_test.go)
	reviewBody   []byte            // the last POST /api/reviews body, opened
	reviewPosts  int               // POST /api/reviews requests
	feedback     *feedbackStub     // POST /api/feedback (feedback_test.go)
	keyMissing   int               // answer /api/decisions 409 key_missing this many times (the key store lost the key)
	uploads      int               // POST /api/keys/{id}/upload requests
	keyPresent   bool              // /upload answers 409 key_present
	putLen       int64             // the last PUT's Content-Length
	putChunked   bool              // the last PUT came chunked (no Content-Length)
	failOnce     bool              // answer "fail" to one /api/decisions only
	gets         atomic.Int32      // GET /api/plan and /api/question_key requests
}

const stubCred = "us1_abcdefghijkl_tag"

func (s *stub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	authed := r.Header.Get("Authorization") == "Bearer "+stubCred && !s.revoked
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/question_key":
		s.gets.Add(1)
		h := sha256.Sum256(s.pub)
		json.NewEncoder(w).Encode(map[string]string{"kem": pqc.Kem, "kdf": "HKDF-SHA384", "aead": "AES-256-GCM",
			"info": pqc.Info, "key": base64.StdEncoding.EncodeToString(s.pub), "sha256": hex.EncodeToString(h[:])})
	case r.Method == "GET" && r.URL.Path == "/api/plan":
		s.gets.Add(1)
		json.NewEncoder(w).Encode(s.manifest)
	case r.URL.Path == "/api/device":
		var d map[string]any
		json.Unmarshal(body, &d)
		if d["keySet"] != s.manifest["key_set"] || d["fp"] == "" || d["hostname"] == "" {
			fail(400, "bad device request")
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"deviceCode": "dc", "userCode": "ABCD-EFGH", "url": s.url + "/device?code=ABCD-EFGH", "interval": 0})
	case r.URL.Path == "/api/device/token":
		switch s.polls++; s.polls {
		case 1:
			json.NewEncoder(w).Encode(map[string]string{"status": "pending"})
			return
		case 2:
			fail(400, "slow_down") // RFC 8628: the client polls 5 s slower and goes on
			return
		case 3:
			w.Header().Set("Retry-After", "7")
			fail(429, "rate_limited")
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"credential": stubCred, "keyId": "abcdefghijkl", "uploadUrl": s.url + "/_upload/session/x"})
	case r.Method == "POST" && r.URL.Path == "/api/enroll" && s.enroll != nil:
		s.enroll.serve(s, w, body)
	case r.Method == "PUT" && r.URL.Path == "/_upload/session/x":
		s.serverKey, s.puts = body, s.puts+1
		s.putLen, s.putChunked = r.ContentLength, slices.Contains(r.TransferEncoding, "chunked")
		json.NewEncoder(w).Encode(map[string]any{"size": len(body)})
	case r.URL.Path == "/api/keys/abcdefghijkl/ready" && authed:
		if s.byWeb && s.serverKey == nil {
			s.notReady++
			fail(409, "the server key has not been uploaded")
			return
		}
		s.ready = true
		if s.allowSend != "" {
			fmt.Fprintf(w, `{"status":"active","allowSendAnyway":%v}`, s.allowSend == "1")
			return
		}
		w.Write([]byte("{}"))
	case r.Method == "POST" && r.URL.Path == "/api/keys/abcdefghijkl/upload" && authed:
		s.uploads++
		if s.keyPresent {
			w.WriteHeader(409)
			json.NewEncoder(w).Encode(map[string]string{"error": "key_present: the key store holds this key; retry the request", "check": "key_present"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"uploadUrl": s.url + "/_upload/session/x", "bytes": len(s.serverKey)})
	case r.Method == "DELETE" && r.URL.Path == "/api/keys/abcdefghijkl" && authed:
		s.revoked = true
		w.Write([]byte("{}"))
	case r.URL.Path == "/api/decisions":
		if !authed || !s.ready {
			fail(401, "invalid credential")
			return
		}
		s.reqIDs = append(s.reqIDs, r.Header.Get("X-Underseal-Req"))
		if s.allowSend != "" {
			w.Header().Set(AllowSendHeader, s.allowSend)
		}
		if s.keyMissing > 0 {
			s.keyMissing--
			w.WriteHeader(409)
			json.NewEncoder(w).Encode(map[string]string{"error": "key_missing: the server key's bytes are not in the key store; " +
				"upload the same server key again (POST /api/keys/{id}/upload, then /ready) and retry", "check": KeyMissing})
			return
		}
		switch {
		case s.drop:
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return
		case s.hang != nil:
			s.arrived <- struct{}{}
			select {
			case <-r.Context().Done():
				s.gaveUp <- struct{}{}
			case <-s.hang:
			}
			return
		case s.fail != 0:
			if s.failOnce {
				defer func() { s.fail, s.failOnce = 0, false }()
			}
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(s.fail)
			e := map[string]any{"error": s.failMsg}
			if s.failCheck != "" {
				e["check"], e["question"] = s.failCheck, s.failQuestion
			}
			if s.failReview != nil {
				e["review"] = s.failReview
			}
			json.NewEncoder(w).Encode(e)
			return
		}
		if s.busy > 0 {
			s.busy--
			w.Header().Set("Retry-After", "0")
			fail(429, "rate")
			return
		}
		if r.Header.Get("Content-Type") != pqc.SealedType { // the whole body comes sealed to the worker
			fail(415, "unsealed body")
			return
		}
		br := pqc.OpenBody(bytes.NewReader(body), s.seed)
		body, err := io.ReadAll(br)
		if err != nil {
			fail(400, "sealed body: "+err.Error())
			return
		}
		s.sealedSeen++
		n := binary.LittleEndian.Uint32(body)
		pt, err := pqc.Open(body[4:4+n], s.seed)
		if err != nil {
			fail(400, "sealed question: "+err.Error())
			return
		}
		s.question, s.payload, s.body = string(pt), body[4+n:], body
		var meta struct {
			K      int    `json:"k"`
			Layout string `json:"layout"`
			Scans  []int  `json:"scans"`
		}
		raw, _, _ := ckks.FramesLoad(s.payload)
		json.Unmarshal(raw, &meta)
		nScans := max(len(meta.Scans), 1)
		s.scans = append(s.scans, nScans)
		meta.K /= ctsPerWindow(meta.Layout) // the server bills windows (k / input.cts_per_window)
		w.Header().Set("X-Underseal-Tokens", strconv.Itoa(62*meta.K))
		if s.cost != "" {
			w.Header().Set("X-Underseal-Cost", s.cost)
		}
		w.Header().Set("Content-Type", pqc.SealedType)
		sw, _ := br.Reply(w)
		defer sw.Close()
		sw.Write(s.decisions(nScans, 62*meta.K))
	case r.URL.Path == FeedbackPath && s.feedback != nil:
		s.feedback.serve(s, w, r, body, authed)
	case r.URL.Path == ReviewsPath || strings.HasPrefix(r.URL.Path, ReviewsPath+"/"):
		s.serveReview(w, r, body, authed, fail)
	default:
		fail(404, r.URL.Path)
	}
}

// decisions is the stub's /api/decisions answer (WIRE SPEC): one frames message, meta {model, order, answers, usage},
// one array a question in name order, each the vector response (per scan: responses[i] when set), grouped when the
// request carried several scans.
func (s *stub) decisions(nScans, tokens int) []byte {
	var blk struct {
		Model     string `json:"model"`
		Questions map[string]struct {
			Type     string          `json:"type"`
			Criteria json.RawMessage `json:"criteria"`
		} `json:"questions"`
	}
	if err := json.Unmarshal([]byte(s.question), &blk); err != nil {
		s.t.Errorf("question block %s: %v", s.question, err)
	}
	order := slices.Sorted(maps.Keys(blk.Questions))
	answers := map[string]any{}
	var arrays [][]byte
	for _, name := range order {
		q := blk.Questions[name]
		if e, ok := s.answerErr[name]; ok {
			answers[name] = map[string]string{"error": e}
			arrays = append(arrays, nil)
			continue
		}
		a := map[string]any{"type": q.Type}
		switch q.Type {
		case "choice":
			var m map[string]string
			json.Unmarshal(q.Criteria, &m)
			a["options"] = slices.Sorted(maps.Keys(m))
		case "score":
			var l []string
			json.Unmarshal(q.Criteria, &l)
			a["levels"] = l
		default:
			a["options"] = []string{"yes", "no"}
		}
		answers[name] = a
		parts := make([][]byte, nScans)
		for i := range parts {
			parts[i] = s.response
			if i < len(s.responses) && s.responses[i] != nil {
				parts[i] = s.responses[i]
			}
		}
		arrays = append(arrays, ckks.ScansDump(parts))
	}
	model := cmp.Or(blk.Model, "ellie")
	usage := map[string]any{"tokens": tokens, "state_tokens": tokens, "question_tokens": 0}
	if s.cost != "" && !s.costHdrOnly {
		usage["cost"] = s.cost
	}
	return framesMsg(map[string]any{"model": model, "order": order, "answers": answers, "usage": usage}, arrays)
}

// framesMsg is a frames message (u32 LE header length, JSON {"v": 1, "meta", "arrays"}, the arrays as u8).
func framesMsg(meta any, arrays [][]byte) []byte {
	specs := make([]any, len(arrays))
	for i, a := range arrays {
		specs[i] = map[string]any{"dtype": "|u1", "shape": []int{len(a)}}
	}
	h, _ := json.Marshal(map[string]any{"v": 1, "meta": meta, "arrays": specs})
	out := binary.LittleEndian.AppendUint32(nil, uint32(len(h)))
	out = append(out, h...)
	for _, a := range arrays {
		out = append(out, a...)
	}
	return out
}

// txt is a plain text's state.
func txt(s string) any { return map[string]string{"text": s} }

// billing is a one-question set (noul) the tests ask.
var billing = map[string]Question{"billing": {Type: TypeNoul, Instructions: "Is this text about billing?"}}

// setup: the stub on the live plan with a small key plan (smallPlan), answering an option response (option 0 of 2).
func setup(t *testing.T) (*stub, *httptest.Server, Options) {
	var man struct {
		Client struct {
			Master string `json:"master"`
		} `json:"client"`
	}
	readJSON(t, "../vectors/h16-g20-a31-l22/manifest.json", &man)
	var plan map[string]any
	readJSON(t, "../vectors/checks/plan-h16-g20-a31-l22.json", &plan)
	var pv struct {
		Seed string `json:"seed"`
		Pub  string `json:"public_key"`
	}
	readJSON(t, "../vectors/pqc.json", &pv)
	seed, _ := hex.DecodeString(pv.Seed)
	pub, _ := hex.DecodeString(pv.Pub)
	master, _ := hex.DecodeString(man.Client.Master)
	dig, err := inputLayout(DevicePreset, ckks.DigitLayout)
	if err != nil {
		t.Fatal(err)
	}
	plan["input"] = dig
	smallPlan(plan)
	s := &stub{t: t, seed: seed, pub: pub, manifest: plan, master: master, response: optionResp(t, master)}
	srv := httptest.NewUnstartedServer(s)
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	s.url = srv.URL
	t.Cleanup(srv.Close)
	opt := Options{Keyring: &keystoretest.Mem{}, RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		Master: master, NoBrowser: true}
	return s, srv, opt
}

var outKeys sync.Map // master (string) -> the response secret the client derives from it

// sealedResp is a response sealed on dummy scores under the response key the client derives from master, meta added to
// its header (the response's dimensions: 512 and 8192 coefficients).
func sealedResp(t testing.TB, master []byte, scores []float64, meta map[string]any) []byte {
	t.Helper()
	p, err := ckks.Preset(DevicePreset)
	if err != nil {
		t.Fatal(err)
	}
	out, ok := outKeys.Load(string(master))
	if !ok {
		out = ckks.Keygen(p, master).Out
		outKeys.Store(string(master), out)
	}
	b, err := p.SealScores(out.([]int64), scores, 1<<28, 512, ckks.OutN, meta, 1)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// optionResp: option 0 of 2.
func optionResp(t testing.TB, master []byte) []byte {
	return sealedResp(t, master, []float64{4.6, -4.7}, nil)
}

// tokenpoolResp: a category answer, cat0 flagged and cat1 not.
func tokenpoolResp(t testing.TB, master []byte) []byte {
	return sealedResp(t, master, []float64{4.6, -4.7}, map[string]any{"readout": "tokenpool", "cats": []string{"cat0", "cat1"},
		"names": []string{"category 0", "category 1"}})
}

// keySha is the sha256 of the first server key a fresh keygen from master draws on the stub's plan.
func keySha(t *testing.T, s *stub) string {
	p, err := ckks.Preset(DevicePreset)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s.manifest)
	var pl Plan
	if err := json.Unmarshal(b, &pl); err != nil {
		t.Fatal(err)
	}
	tops := map[int]int{}
	for k, v := range pl.RotLevels {
		n, _ := strconv.Atoi(k)
		tops[n] = v
	}
	h := sha256.Sum256(ckks.Keygen(p, s.master).ServerKey(DevicePreset, tops, pl.RelinTop, pl.Order))
	return hex.EncodeToString(h[:])
}

// smallPlan trims the plan's server key to a relinearization key and one rotation key, both at level 1, so the many
// sign-ins of the tests build and upload less (the live plan's key set is checked byte for byte in internal/ckks).
func smallPlan(m map[string]any) {
	m["rot_levels"], m["relin_top"] = map[string]any{"2": 1}, 1
	m["order"] = []any{"relin", "2"}
}

func TestDecideFlow(t *testing.T) {
	s, srv, opt := setup(t)
	dir := t.TempDir()
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	c, err := Open(dir, opt)
	if err != nil {
		t.Fatal(err)
	}

	// never auto-setup: decide before setup refuses and sends nothing
	if _, _, err := c.Decide(context.Background(), "", txt("hi"), billing); err == nil || !strings.Contains(err.Error(), "not set up") {
		t.Fatalf("decide before setup: %v", err)
	}
	if s.question != "" || s.serverKey != nil {
		t.Fatal("something was sent before setup")
	}
	pv, err := c.SetupPreview()
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := c.ks.Get(); m != nil {
		t.Fatal("preview stored a key")
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err == nil {
		t.Fatal("preview wrote state")
	}
	if _, err := c.SetupConfirm("bogus"); err == nil {
		t.Fatal("confirm with a wrong token")
	}
	dev, err := c.SetupConfirm(pv.Token)
	if err != nil {
		t.Fatal(err)
	}
	if dev.Fingerprint != pv.Fingerprint {
		t.Fatal("stored key is not the previewed one")
	}
	if _, err := c.SetupPreview(); err != ErrSetUp {
		t.Fatalf("second setup: %v", err)
	}
	t.Logf("setup preview:\n%s\n%s\n%s", pv.Text, pv.Image, pv.Fingerprint)

	// not signed in: nothing is sent
	if _, _, err := c.Decide(context.Background(), "", txt("hi"), billing); err == nil || !strings.Contains(err.Error(), "not signed in") {
		t.Fatalf("decide before sign-in: %v", err)
	}
	var waits []time.Duration
	pollSleep = func(d time.Duration) { waits = append(waits, d) }
	defer func() { pollSleep = noPoll }()
	si, err := c.StartSignIn()
	if err != nil || si.UserCode != "ABCD-EFGH" || !strings.HasSuffix(si.URL, "/device?code=ABCD-EFGH") {
		t.Fatal(si, err)
	}
	if err := si.Wait(); err != nil || !s.ready {
		t.Fatal("sign-in:", err)
	}
	// polls: pending (1 s), slow_down (+5 s: 6 s), 429 Retry-After 7 (7 s), then the credential
	if want := []time.Duration{time.Second, 6 * time.Second, 7 * time.Second}; !slices.Equal(waits, want) {
		t.Fatalf("poll waits %v, want %v", waits, want)
	}
	if cred, _ := c.ks.Credential(); cred != stubCred {
		t.Fatal("credential not stored")
	}

	s.busy = 1 // one 429: retried with the same request id
	qs := map[string]Question{
		"billing": {Type: TypeNoul, Instructions: "Is this text about billing?"},
		"topic":   {Type: TypeChoice, Instructions: "What is it about?", Criteria: map[string]string{"refund": "money back", "account": ""}},
		"urgency": {Type: TypeScore, Instructions: "How urgent?", Criteria: []string{"low", "high"}},
	}
	var tlog bytes.Buffer
	c.SetTiming(&tlog)
	res, alert, err := c.Decide(context.Background(), "", txt("Hello, I was charged twice for my subscription."), qs)
	c.SetTiming(nil)
	if err != nil || alert != nil {
		t.Fatal(err, alert)
	}
	// --timing: the streamed POST's marks, in order (the upload ends after the encryption it carries), then decrypt;
	// timing_s: upload_os, upload and server (first byte - upload done) beside encrypt. darwin and linux read the send
	// queue (upload done = acknowledged); elsewhere only the hand-off to the OS is known.
	sq := runtime.GOOS == "darwin" || runtime.GOOS == "linux"
	marks := []string{"POST starts", "encrypt done", "upload handed to OS (last body byte written to the socket)", "first response byte", "POST answered", "decrypt"}
	keys := []string{"encrypt", "upload_os", "request", "decrypt"}
	if sq {
		marks = slices.Insert(marks, 3, "upload done (send queue empty: last body byte acknowledged)")
		marks[4] = "first response byte (server: "
		keys = append(keys, "upload", "server")
	}
	at := -1
	for _, m := range marks {
		i := strings.Index(tlog.String(), m)
		if i <= at {
			t.Fatalf("--timing: %q missing or out of order:\n%s", m, tlog.String())
		}
		at = i
	}
	t.Logf("--timing (stub, loopback):\n%s", tlog.String())
	for _, k := range keys {
		if res.Info.Timing[k] <= 0 {
			t.Fatalf("timing_s %v: no %s", res.Info.Timing, k)
		}
	}
	if len(s.reqIDs) != 2 || s.reqIDs[0] != s.reqIDs[1] || len(s.reqIDs[0]) != 32 {
		t.Fatalf("request ids %v", s.reqIDs)
	}
	// the registered server key is byte-identical to the first server key a fresh keygen draws for this master
	if h := sha256.Sum256(s.serverKey); hex.EncodeToString(h[:]) != keySha(t, s) {
		t.Fatal("registered server key differs from keygen's")
	}
	if s.question != `{"questions":{"billing":{"instructions":"Is this text about billing?","type":"noul"},`+
		`"topic":{"criteria":{"account":"","refund":"money back"},"instructions":"What is it about?","type":"choice"},`+
		`"urgency":{"criteria":["low","high"],"instructions":"How urgent?","type":"score"}}}` {
		t.Fatalf("question %s", s.question)
	}
	meta, arrs, err := ckks.FramesLoad(s.payload)
	if err != nil || res.Info.Windows != 1 || len(arrs) != 2 || !strings.Contains(string(meta), `"layout": "hb-digit-v1"`) {
		t.Fatalf("payload: %v %d arrays %s", err, len(arrs), meta[:80])
	}
	yes := true // the stub's answer: option 0 of 2
	b := res.Answers["billing"]
	if res.Model != "ellie" || b.Noul == nil || (*b.Noul > 0.5) != yes || res.Info.TLSGroup != "X25519MLKEM768" || res.Usage.Tokens != 62 {
		t.Fatalf("result %+v", res)
	}
	tp, ur := res.Answers["topic"], res.Answers["urgency"]
	if want := map[bool]string{true: "account", false: "refund"}[yes]; tp.Choice != want || *tp.Confidence != tp.Probabilities[want] ||
		math.Abs(tp.Probabilities["account"]+tp.Probabilities["refund"]-1) > 1e-3 {
		t.Fatalf("choice %+v", tp)
	}
	if ur.Score == nil || math.Abs(*ur.Score-Round2(ur.Probabilities["low"]+2*ur.Probabilities["high"])) > 0.011 ||
		ur.Legend["1"] != "low" || ur.Legend["2"] != "high" || (*ur.Score < 1.5) != yes {
		t.Fatalf("score %+v", ur)
	}
	j, _ := json.Marshal(res)
	t.Logf("decision %s", j)
	if strings.Contains(string(j), "tls_group") || !strings.Contains(string(j), `"usage":{"tokens":62}`) {
		t.Fatalf("decision JSON %s", j)
	}
	twoDP(t, res)

	// an answer with categories: no options; the answer's header carries its categories
	var tpv struct {
		Meta struct{ Cats, Names []string }
		Want struct {
			Flags  map[string]bool
			Answer []string
		}
	}
	tpv.Meta.Cats, tpv.Meta.Names = []string{"cat0", "cat1"}, []string{"category 0", "category 1"}
	tpv.Want.Flags, tpv.Want.Answer = map[string]bool{"cat0": true, "cat1": false}, []string{"cat0"}
	optResp := s.response
	s.response = tokenpoolResp(t, s.master)
	if _, _, err := c.Decide(context.Background(), "sensitive", txt("x"), billing); err == nil || !strings.Contains(err.Error(), "req_model") {
		t.Fatalf("a named category: %v", err)
	}
	sens := map[string]Question{"sensitive": {Type: TypeNoul, Instructions: "Sensitive?"}, "which": {Type: TypeChoice,
		Instructions: "Which?", Criteria: map[string]string{"a": "", "b": ""}}, "lvl": {Type: TypeScore, Instructions: "How much?", Criteria: []string{"1", "2"}}}
	res, _, err = c.Decide(context.Background(), "", txt("My SSN is 078-05-1120."), sens)
	if err != nil {
		t.Fatal(err)
	}
	a := res.Answers["sensitive"]
	flags := map[string]bool{}
	for k, cat := range a.Categories {
		flags[k] = cat.Flagged
	}
	if !strings.HasPrefix(s.question, `{"questions":`) || res.Model != "ellie" || !maps.Equal(flags, tpv.Want.Flags) ||
		!slices.Equal(a.Flagged(), names(tpv.Want.Answer, tpv.Meta.Cats, tpv.Meta.Names)) || a.Categories["cat0"].Name != tpv.Meta.Names[0] ||
		a.Noul == nil || (*a.Noul >= 0.5) != (len(tpv.Want.Answer) > 0) {
		t.Fatalf("tokenpool: question %s result %+v, want %v", s.question, res, tpv.Want)
	}
	if w := res.Answers["which"]; w.Choice != "cat0" && w.Choice != "cat1" || res.Answers["lvl"].Error == "" {
		t.Fatalf("tokenpool choice / score: %+v", res.Answers)
	}
	twoDP(t, res)
	s.response = optResp

	// grouping: texts sent together are one request, meta "scans", one answer each
	texts := []string{strings.Repeat("a", 300), "", strings.Repeat("é", 200)}
	states := []any{txt(texts[0]), txt(texts[1]), txt(texts[2])}
	rs, _, err := c.DecideMany(context.Background(), "", states, qs)
	if err != nil || len(rs) != 3 {
		t.Fatal(err, rs)
	}
	// hb-digit-v1: two ciphertexts a window, A then B; k and scans count ciphertexts, no subset_k;
	// the answers and usage stay per window; the request passes the server's checks
	if meta, arrs, _ := ckks.FramesLoad(s.payload); !strings.HasPrefix(string(meta), `{"k": 10, "layout": "hb-digit-v1", "scans": [4, 2, 4], "cts": [`) || len(arrs) != 10 {
		t.Fatalf("grouped meta %s (%d arrays)", meta[:80], len(arrs))
	}
	for i, want := range []int{2, 1, 2} {
		if r := rs[i]; r.Info.Windows != want || r.Info.Scans != 3 || r.Usage.Tokens != 62*want || (*r.Answers["billing"].Noul > 0.5) != yes ||
			r.Answers["topic"].Choice != res0(t, rs).Answers["topic"].Choice {
			t.Fatalf("scan %d: %+v", i, r)
		}
	}

	var cp ckks.CheckPlan
	pj, _ := json.Marshal(s.manifest)
	json.Unmarshal(pj, &cp)
	if note, err := ckks.CheckRequest(s.body, &cp); err != nil || note != "" {
		t.Fatalf("digit request checks: %v %s", err, note)
	}

	// the cost: the server's receipt as written for one state; a grouped request's split by windows, summing to it
	s.cost = "0.001705"
	if rs, _, err = c.DecideMany(context.Background(), "", states, qs); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"0.000682", "0.000341", "0.000682"} {
		if rs[i].Usage.Cost != want {
			t.Fatalf("grouped cost %d: %q, want %q", i, rs[i].Usage.Cost, want)
		}
	}
	for _, c0 := range []struct {
		cost    string
		hdrOnly bool
		want    string
	}{{"0.000341", false, "0.000341"}, {"0.01", true, "0.01"}, {"1e-4", false, ""}, {"-0.5", false, ""}, {"0.0000001", false, ""}} {
		s.cost, s.costHdrOnly = c0.cost, c0.hdrOnly
		r, _, err := c.Decide(context.Background(), "", txt("x"), billing)
		if err != nil || r.Usage.Cost != c0.want {
			t.Fatalf("cost %q (header only %v): %q %v, want %q", c0.cost, c0.hdrOnly, r.Usage.Cost, err, c0.want)
		}
		if j, _ := json.Marshal(r); c0.want != "" && !strings.Contains(string(j), `"usage":{"tokens":62,"cost":"`+c0.want+`"}`) {
			t.Fatalf("decision JSON %s", j)
		}
	}
	s.cost, s.costHdrOnly = "", false

	// concurrent calls pending while a request is in flight go out together as the next request (never waited for)
	c.mu.Lock()
	s.scans = nil
	var wg sync.WaitGroup
	got := make([]*Decision, 5)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := billing
			if i == 4 {
				q = map[string]Question{"other": {Type: TypeNoul, Instructions: "Another question?"}} // its own request
			}
			got[i], _, _ = c.Decide(context.Background(), "", txt(strings.Repeat("x", 50*i+1)), q) // never empty (B22 refuses it)
		}()
	}
	for {
		c.scansMu.Lock()
		n := len(c.scans)
		c.scansMu.Unlock()
		if n == 5 {
			break
		}
		runtime.Gosched()
	}
	c.mu.Unlock()
	wg.Wait()
	if slices.Sort(s.scans); !slices.Equal(s.scans, []int{1, 4}) {
		t.Fatalf("requests carried %v scans, want one of 4 and one of 1", s.scans)
	}
	for i, r := range got {
		if r == nil || r.Info.Windows != 1 || (i < 4) != (r.Info.Scans == 4) {
			t.Fatalf("concurrent %d: %+v", i, r)
		}
	}
	// a caller that gave up is not sent
	c.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, _, err := c.Decide(ctx, "", txt("gone"), billing)
		errc <- err
	}()
	for {
		c.scansMu.Lock()
		n := len(c.scans)
		c.scansMu.Unlock()
		if n == 1 {
			break
		}
		runtime.Gosched()
	}
	cancel()
	c.mu.Unlock()
	if err := <-errc; err == nil {
		t.Fatal("a cancelled call was answered")
	}
	if len(c.scans) != 0 {
		t.Fatalf("%d scans left queued", len(c.scans))
	}

	st := c.Status()
	if !st.SetUp || st.Alert != nil || st.Image != pv.Image || st.LastTLS == nil || st.LastTLS.Group != "X25519MLKEM768" ||
		st.Registered == nil || !strings.HasPrefix(st.SignIn, "signed in") {
		t.Fatalf("status %+v", st)
	}
	t.Logf("status:\n%s", st.Text())

	// key change: another key in the store -> alert with both images, and no request is made
	c.ks.Delete()
	other := make([]byte, 32)
	other[0] = 1
	c.ks.Set(other)
	s.payload = nil
	_, alert, err = c.Decide(context.Background(), "", txt("x"), billing)
	if err == nil || alert == nil || s.payload != nil || !strings.Contains(alert.Images, "registered") {
		t.Fatalf("key change: %v %+v", err, alert)
	}
	t.Logf("alert: %s\n%s", alert.Reason, alert.Images)

	// reset revokes on the server and forgets the credential
	c.ks.Delete()
	c.ks.Set(opt.Master)
	c.ks.SetCredential(stubCred)
	if err := c.Reset(); err != nil || !s.revoked {
		t.Fatal("reset:", err, s.revoked)
	}
	if cred, _ := c.ks.Credential(); cred != "" {
		t.Fatal("credential kept after reset")
	}
}

// TestDefaultAPIURL (B3): a fresh install talks to the product API with no settings; the environment and config.json
// override it, and an unfilled plugin placeholder does not.
// twoDP: every number in a Decision's JSON (what the CLI and MCP carry) has at most 4 decimals (probabilities) or 2
// (score), never the raw CKKS value (Li-Micciancio: the noise bits plus the server keys could leak the secret; every
// probability is a function of the scores rounded to 2 decimals).
func twoDP(t *testing.T, res *Decision) {
	t.Helper()
	b, _ := json.Marshal(res)
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	n := 0
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		if x, ok := tok.(json.Number); ok {
			n++
			if i := strings.Index(string(x), "."); i >= 0 && len(x)-i-1 > 4 || strings.ContainsAny(string(x), "eE") {
				t.Fatalf("JSON number %s has more than 4 decimals", x)
			}
		}
	}
	for _, a := range res.Answers {
		if a.Score != nil && *a.Score != Round2(*a.Score) {
			t.Fatalf("score %v is not 2-decimal", *a.Score)
		}
	}
	if n == 0 {
		t.Fatal("no numbers")
	}
}

func res0(t *testing.T, rs []*Decision) *Decision {
	t.Helper()
	if len(rs) == 0 || rs[0] == nil {
		t.Fatal("no decision")
	}
	return rs[0]
}

func TestRound2(t *testing.T) {
	for in, want := range map[float64]string{0.123456789: "0.12", -0.004: "0", 1.005000001: "1.01", -2.7182818: "-2.72", 3: "3"} {
		if got := strconv.FormatFloat(Round2(in), 'f', -1, 64); got != want {
			t.Errorf("Round2(%v) = %s, want %s", in, got, want)
		}
	}
}

func TestDefaultAPIURL(t *testing.T) {
	// opt: the plugin's api_url option as Claude Code exports it to the hooks (CLAUDE_PLUGIN_OPTION_API_URL); the MCP
	// server gets the same value as UNDERSEAL_API_URL, so the hooks and the tools must reach the same API.
	for _, tc := range []struct{ env, opt, cfg, want string }{
		{"", "", "", DefaultAPIURL},
		{"${user_config.api_url}", "", "", DefaultAPIURL},
		{"", "", `{"api_url": "https://eu.example"}`, "https://eu.example"},
		{"https://local.example", "", `{"api_url": "https://eu.example"}`, "https://local.example"},
		{"", "https://plugin.example", `{"api_url": "https://eu.example"}`, "https://plugin.example"},
		{"https://plugin.example", "https://plugin.example", "", "https://plugin.example"},
		{"https://local.example", "https://plugin.example", "", "https://local.example"},
	} {
		dir := t.TempDir()
		if tc.cfg != "" {
			os.WriteFile(filepath.Join(dir, "config.json"), []byte(tc.cfg), 0o600)
		}
		t.Setenv("UNDERSEAL_API_URL", tc.env)
		t.Setenv(PluginAPIURLEnv, tc.opt)
		c, err := Open(dir, Options{Keyring: &keystoretest.Mem{}})
		if err != nil || c.cfg.APIURL != tc.want {
			t.Fatalf("env %q opt %q cfg %q: %v %q, want %q", tc.env, tc.opt, tc.cfg, err, c.cfg.APIURL, tc.want)
		}
	}
}

// TestSharedConfigDir: the CLI, the plugin and the .mcpb share one config dir. B signs in again while A is open;
// A's next call sees B's registration, and A's save (pins, TLS) keeps it. Concurrent saves from both lose nothing.
func TestSharedConfigDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("UNDERSEAL_API_URL", "https://api.example")
	ring := &keystoretest.Mem{}
	a, err := Open(dir, Options{Keyring: ring})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Open(dir, Options{Keyring: ring})
	a.st.Key = &Registration{ID: "old"}
	a.save(fKey)
	b.reload()
	b.st.Key = &Registration{ID: "new"} // B: signin
	if err := b.save(fKey); err != nil {
		t.Fatal(err)
	}
	a.st.QuestionKey = map[string]string{"https://api.example": "aa"} // A: classify with its stale state in memory
	a.st.LastTLS = &TLSSeen{Group: "g"}
	if err := a.save(fPins, fTLS); err != nil {
		t.Fatal(err)
	}
	st, _ := readState(dir)
	if st.Key == nil || st.Key.ID != "new" || st.QuestionKey["https://api.example"] != "aa" || a.st.Key.ID != "new" {
		t.Fatalf("state %+v (A %+v)", st, a.st)
	}
	if a.Status(); a.st.Key.ID != "new" {
		t.Fatal("A's next call did not see B's registration")
	}

	var wg sync.WaitGroup
	for i := range 40 {
		c := a
		if i%2 == 1 {
			c = b
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.mu.Lock()
			defer c.mu.Unlock()
			c.st.QuestionKey = map[string]string{fmt.Sprint("u", i): "x"}
			if err := c.save(fPins); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if st, _ := readState(dir); len(st.QuestionKey) != 41 || st.Key.ID != "new" {
		t.Fatalf("after concurrent saves: %d pins, key %+v", len(st.QuestionKey), st.Key)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.lock")); !os.IsNotExist(err) {
		t.Fatal("state.lock left behind")
	}
}

// TestStaleLock: a lock left by a killed process is taken over.
func TestStaleLock(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.lock")
	os.WriteFile(p, []byte("1"), 0o600)
	old := time.Now().Add(-time.Minute)
	os.Chtimes(p, old, old)
	unlock, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

// names: the categories' names (the response header's, in cats order) for cats.
func names(cs, cats, ns []string) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = ns[slices.Index(cats, c)]
	}
	return out
}

// A device set up by a client on an older preset is told to set up again: no key-change alert, nothing sent.
func TestOldPresetDeviceAsksForSetup(t *testing.T) {
	s, srv, opt := setup(t)
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	c, err := Open(t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	pv, err := c.SetupPreview()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetupConfirm(pv.Token); err != nil {
		t.Fatal(err)
	}
	c.st.Device.Preset = "a-n15"
	_, _, alert, err := c.loadKey()
	if alert != nil || err == nil || !strings.Contains(err.Error(), "run setup again") {
		t.Fatalf("old-preset device: alert %v, err %v", alert, err)
	}
	_ = s
}

// setup --server-key-file: the server key (and only it) goes to a new file, the link is the console's upload page for
// the code, nothing is uploaded by the client, and the key activates once the console's upload has landed (409 before).
func TestServerKeyFile(t *testing.T) {
	s, srv, opt := setup(t)
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	s.byWeb = true
	c, err := Open(t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	pv, err := c.SetupPreview()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetupConfirm(pv.Token); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "server-key.bin")
	os.WriteFile(path, []byte("x"), 0o600)
	if _, err := c.StartSignInServerKeyFile(path); err == nil {
		t.Fatal("overwrote an existing file")
	}
	os.Remove(path)
	var file []byte
	var fileMu sync.Mutex             // file is set here while the sign-in goroutine polls (go test -race)
	pollSleep = func(time.Duration) { // the person uploads the file in the console after the client's first 409
		fileMu.Lock()
		defer fileMu.Unlock()
		if s.notReady > 0 && s.serverKey == nil && file != nil {
			s.serverKey = file
		}
	}
	defer func() { pollSleep = noPoll }()
	si, err := c.StartSignInServerKeyFile(path)
	if err != nil || si.URL != srv.URL+"/keys/new?code=ABCD-EFGH" || si.KeyFile != path {
		t.Fatal(si, err)
	}
	fileMu.Lock()
	file, err = os.ReadFile(path)
	fileMu.Unlock()
	if err != nil || len(file) != si.KeyBytes {
		t.Fatal(len(file), err)
	}
	if err := si.Wait(); err != nil || !s.ready || s.notReady == 0 {
		t.Fatal("sign-in:", err, s.ready, s.notReady)
	}
	if s.puts != 0 {
		t.Fatal("the client uploaded the server key itself")
	}
	if h := sha256.Sum256(file); hex.EncodeToString(h[:]) != keySha(t, s) {
		t.Fatal("the file is not the server key")
	}
	if m, _ := c.ks.Get(); bytes.Contains(file, m) {
		t.Fatal("the file holds the master seed")
	}
	if st := c.Status(); st.Registered == nil || st.Registered.RegisteredAt.IsZero() {
		t.Fatalf("not active after the upload: %+v", st.Registered)
	}
	if _, _, err := c.Decide(context.Background(), "", txt("Hello, I was charged twice."), billing); err != nil {
		t.Fatal(err)
	}
}

// TestKeyMissingReupload: a 409 key_missing makes the client upload the same server key once
// (POST /api/keys/{id}/upload, PUT, /ready: byte for byte the key set up, derived again from the device key) and
// re-send the same request (same request id), waiting KeySettle for the server's copy. Still key_missing after
// that is a clear error, never a second upload or a loop; key_present (the store has it again) is a plain re-send.
func TestKeyMissingReupload(t *testing.T) {
	s, srv, opt := setup(t)
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	c, err := Open(t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	pv, err := c.SetupPreview()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetupConfirm(pv.Token); err != nil {
		t.Fatal(err)
	}
	pollSleep = func(time.Duration) {}
	t.Cleanup(func() { pollSleep = noPoll })
	si, err := c.StartSignIn()
	if err != nil || si.Wait() != nil {
		t.Fatal("sign-in", err)
	}
	setUp := append([]byte(nil), s.serverKey...)
	if s.puts != 1 {
		t.Fatalf("puts %d", s.puts)
	}

	// once: re-upload, then the same request again, answered
	s.keyMissing, s.reqIDs = 1, nil
	res, _, err := c.Decide(context.Background(), "", txt("Hello, I was charged twice."), billing)
	if err != nil || res == nil {
		t.Fatal("after a re-upload:", err)
	}
	if s.uploads != 1 || s.puts != 2 || !bytes.Equal(s.serverKey, setUp) {
		t.Fatalf("uploads %d puts %d, same key %v", s.uploads, s.puts, bytes.Equal(s.serverKey, setUp))
	}
	if len(s.reqIDs) != 2 || s.reqIDs[0] != s.reqIDs[1] {
		t.Fatalf("request ids %v: want the same id re-sent once", s.reqIDs)
	}
	if res.Info.Timing["reupload"] <= 0 {
		t.Fatalf("timing %v: no reupload stage", res.Info.Timing)
	}
	t.Logf("re-upload of %d bytes: %.3f s (stub, loopback)", len(setUp), res.Info.Timing["reupload"])

	// the server's copy is late: one re-upload, re-sent after the settle waits until answered
	noSleep(t)
	s.keyMissing, s.reqIDs = 3, nil
	if _, _, err = c.Decide(context.Background(), "", txt("late copy"), billing); err != nil {
		t.Fatal("late copy:", err)
	}
	if s.uploads != 2 || s.puts != 3 || len(s.reqIDs) != 4 {
		t.Fatalf("late copy: uploads %d puts %d requests %d", s.uploads, s.puts, len(s.reqIDs))
	}

	// still missing after every re-send: one re-upload, a bounded re-send, then a clear error (no loop)
	s.keyMissing, s.reqIDs = 100, nil
	_, _, err = c.Decide(context.Background(), "", txt("again"), billing)
	if err == nil || !strings.Contains(err.Error(), "lost this computer's server key again") {
		t.Fatalf("still key_missing: %v", err)
	}
	if s.uploads != 3 || s.puts != 4 || len(s.reqIDs) != 1+len(KeySettle) {
		t.Fatalf("looped: uploads %d puts %d requests %d", s.uploads, s.puts, len(s.reqIDs))
	}
	if c.st.Key == nil {
		t.Fatal("a key_missing dropped the registration")
	}
	s.keyMissing = 0

	// key_present: no PUT, just the re-send
	s.keyMissing, s.keyPresent, s.reqIDs = 1, true, nil
	if _, _, err = c.Decide(context.Background(), "", txt("present"), billing); err != nil {
		t.Fatal("key_present:", err)
	}
	if s.uploads != 4 || s.puts != 4 || len(s.reqIDs) != 2 {
		t.Fatalf("key_present: uploads %d puts %d requests %d", s.uploads, s.puts, len(s.reqIDs))
	}
}

// TestWindowCap: a state over the plan's max_windows is refused here, before it is encrypted or
// sent, with the server's 413 sentence; states that fit alone but not together go out in groups within the cap (the
// cap learnt from the plan of the first request); a plan without max_windows leaves the check to the server.
func TestWindowCap(t *testing.T) {
	s, c := ready(t)
	s.manifest["max_windows"] = 80
	defer delete(s.manifest, "max_windows")
	// a text state encrypts as its bare text: 80 windows hold 20,480 bytes, and 20,481 is 81 windows
	n := len(s.reqIDs)
	_, _, err := c.Decide(context.Background(), "", txt(strings.Repeat("x", 20481)), billing)
	var tl *TooLongError
	if !errors.As(err, &tl) || tl.Windows != 81 || tl.Max != 80 || tl.Text != 20481 || tl.Usable != 20480 || len(s.reqIDs) != n ||
		err.Error() != "This text is too long to check in one request: 20,481 bytes; one request holds 20,480 bytes of it "+
			"(80 windows of 256 bytes). Split the text into smaller requests." {
		t.Fatalf("over the cap: %v %+v (%d requests sent)", err, tl, len(s.reqIDs)-n)
	}
	if why, fix := FailReason(err); why != "it is too long to check in one request (20,481 bytes; one request holds 20,480 bytes of this text)" ||
		fix != "Split it into smaller parts, then send again." {
		t.Fatalf("hook text %q %q", why, fix)
	}
	s.manifest["max_windows"] = 8 // at the cap: 8 windows (2,048 bytes) exactly, quotes and backslashes not escaped
	if _, _, err := c.Decide(context.Background(), "", txt(strings.Repeat(`x"\`, 2048/3)+"xx"), billing); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	// whole characters: 62 windows (15,872 bytes) hold 7,936 two-byte characters, a third-byte cut is never offered
	s.manifest["max_windows"] = 62
	_, _, err = c.Decide(context.Background(), "", txt("x"+strings.Repeat("é", 8000)), billing)
	if !errors.As(err, &tl) || tl.Windows != 63 || tl.Text != 16001 || tl.Usable != 15871 {
		t.Fatalf("multibyte text over the cap: %v %+v", err, tl)
	}
	// any other state is its own bytes, all of them counted: {"a":"" + 16000 y + "","n":5} is 16,014
	_, _, err = c.Decide(context.Background(), "", map[string]any{"a": strings.Repeat("y", 16000), "n": 5}, billing)
	if !errors.As(err, &tl) || tl.Windows != 63 || tl.Text != 16014 || tl.Usable != 15872 {
		t.Fatalf("joined state over the cap: %v %+v", err, tl)
	}
	s.manifest["max_windows"] = 3
	c.maxWin = 0 // a fresh process: the cap is learnt from the plan of the first request
	s.scans = nil
	ds, _, err := c.DecideMany(context.Background(), "", []any{txt("a"), txt("b"), txt("c"), txt("d")}, billing)
	if err != nil || len(ds) != 4 || !slices.Equal(s.scans, []int{3, 1}) {
		t.Fatalf("grouped within the cap: %v, requests carried %v scans", err, s.scans)
	}
	delete(s.manifest, "max_windows")
	c.maxWin = 0 // a fresh process again (a running one groups by the last plan's cap once more)
	s.scans = nil
	if _, _, err := c.DecideMany(context.Background(), "", []any{txt("a"), txt("b"), txt("c"), txt("d")}, billing); err != nil ||
		!slices.Equal(s.scans, []int{4}) {
		t.Fatalf("no cap in the plan: %v, %v", err, s.scans)
	}
}

// TestStatePlaintext: a state encrypts as bare text, never JSON (the models were trained and benched on bare text):
// one string field is exactly its UTF-8 bytes, any other state is its own bytes as given (RenderState) (PROTOCOL.md "State
// plaintext"), and the bytes the digit layout places in the slots come back out as exactly the input text.
func TestStatePlaintext(t *testing.T) {
	for _, tc := range []struct {
		state any
		want  string
		text  int
	}{
		{map[string]string{"text": `say "hi" \ é` + "\n\x01"}, `say "hi" \ é` + "\n\x01", 15},
		{map[string]string{"body": "only field"}, "only field", 10},
		{"a Go string", "a Go string", 11},
		{json.RawMessage(` "a JSON string" `), "a JSON string", 13},
		{json.RawMessage(`{"text": "", "n": 2}`), `{"text": "", "n": 2}`, 20},
		{json.RawMessage("{ \"z\" :\t\"last\",\n  \"a\": [1,2.50] }"), "{ \"z\" :\t\"last\",\n  \"a\": [1,2.50] }", 33},
		{json.RawMessage(`{"a":"x","a":"y"}`), `{"a":"x","a":"y"}`, 17},
		{map[string]any{"z": "<last>", "a": []int{1, 2}}, `{"a":[1,2],"z":"<last>"}`, 24},
		{map[string]any{"text": 7}, `{"text":7}`, 10},
	} {
		got, n, err := stateBytes(tc.state)
		if err != nil || string(got) != tc.want || n != tc.text {
			t.Errorf("%v: %q %d %v, want %q %d", tc.state, got, n, err, tc.want, tc.text)
		}
	}
	p, err := ckks.Preset(DevicePreset)
	if err != nil {
		t.Fatal(err)
	}
	k := traceK(p)
	for _, txt := range []string{"I was charged twice", strings.Repeat(`ab"c\é`+"\n", 100)} {
		plain, _, _ := stateBytes(map[string]string{"text": txt})
		_, wins, err := ckks.TraceWindows([][]byte{plain})
		if err != nil {
			t.Fatal(err)
		}
		vs, err := placeWindows(ckks.DigitLayout, wins, p.Slots, k)
		if err != nil {
			t.Fatal(err)
		}
		var out []byte
		for i := 0; i < len(vs); i += 2 {
			b, _, err := ckks.DigitUnplace(vs[i], vs[i+1], p.Slots, k)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, b...)
		}
		if got := strings.TrimRight(string(out), "\x00"); got != txt {
			t.Fatalf("placed plaintext %q, want the text %q", got[:min(len(got), 40)], txt[:min(len(txt), 40)])
		}
	}
}

// TestPlaintextParity: client -> server parity on both layouts. A text state's payload, opened from its wire bytes as
// the server reads them, is exactly the text's UTF-8 bytes; a wrapped plaintext ({"text":...}, the B7 bug) fails.
func TestPlaintextParity(t *testing.T) {
	for _, layout := range PayloadLayouts {
		in, err := InputFor(DevicePreset, layout)
		if err != nil {
			t.Fatal(err)
		}
		pl := &Plan{Preset: DevicePreset, Layout: layout, Input: in, InLevel: 22, InScale: 2113011712.9986672}
		for _, txt := range []string{ParityText, "", "x", strings.Repeat("é", 300)} {
			if w, err := PlaintextParity(pl, txt); err != nil || w != ckks.Windows(len(txt)) {
				t.Fatalf("%s %q: %d windows, %v", layout, txt[:min(len(txt), 20)], w, err)
			}
		}
		wrapped, _ := CanonicalJSON(map[string]string{"text": "I was charged twice"})
		if _, err := parityOf(pl, wrapped, "I was charged twice"); err == nil {
			t.Fatalf("%s: a wrapped plaintext passed parity", layout)
		}
	}
}

// TestRenderStateVectors: RenderState on vectors/state-render.json: a string (or one string field) is its bytes, any
// other state its own bytes exactly as sent (odd whitespace, key order, duplicate keys, number forms survive).
func TestRenderStateVectors(t *testing.T) {
	b, err := os.ReadFile("../vectors/state-render.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct{ State, Plaintext string }
	}
	if err := json.Unmarshal(b, &v); err != nil || len(v.Cases) < 5 {
		t.Fatalf("%d cases, %v", len(v.Cases), err)
	}
	for _, c := range v.Cases {
		got, err := RenderState(json.RawMessage(c.State))
		if err != nil || string(got) != c.Plaintext {
			t.Errorf("%s: %q %v, want %q", c.State, got, err, c.Plaintext)
		}
	}
	for _, bad := range []string{`{"a":`, `{} {}`, ``} {
		if _, err := RenderState(json.RawMessage(bad)); err == nil {
			t.Errorf("%q rendered", bad)
		}
	}
}
