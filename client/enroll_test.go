package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// enrollStub is the server's POST /api/enroll: it accepts tok; status/msg answer instead when set.
type enrollStub struct {
	tok    string
	status int
	msg    string
	calls  int
	got    map[string]any
}

func (e *enrollStub) serve(s *stub, w http.ResponseWriter, body []byte) {
	e.calls++
	json.Unmarshal(body, &e.got)
	if e.status != 0 {
		w.WriteHeader(e.status)
		json.NewEncoder(w).Encode(map[string]string{"error": e.msg})
		return
	}
	if e.got["token"] != e.tok || e.got["keySet"] != s.manifest["key_set"] || e.got["fp"] == "" || e.got["hostname"] == "" {
		w.WriteHeader(401)
		json.NewEncoder(w).Encode(map[string]string{"error": "enroll_token: this roll out token is not valid"})
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"credential": stubCred, "keyId": "abcdefghijkl", "uploadUrl": s.url + "/_upload/session/x"})
}

const testTok = "ue1_AbCdEfGh1234_" + "0123456789abcdefghijABCDEFGHIJ01"

// managed points the managed settings folder at a temp dir holding a drop-in with env (and no token in the env).
func managed(t *testing.T, env map[string]string, extra map[string]any) {
	t.Helper()
	d := t.TempDir()
	saved := managedDir
	managedDir = func() string { return d }
	t.Cleanup(func() { managedDir = saved })
	t.Setenv(EnrollEnv, "")
	doc := map[string]any{"enabledPlugins": map[string]bool{"underseal@underseal": true}, "env": env}
	for k, v := range extra {
		doc[k] = v
	}
	b, _ := json.Marshal(doc)
	os.MkdirAll(filepath.Join(d, "managed-settings.d"), 0o755)
	if err := os.WriteFile(filepath.Join(d, "managed-settings.d", "underseal.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// enrollClient: a client on the stub with no key, the stub answering with categories; the join runs in-process.
func enrollClient(t *testing.T) (*stub, *Client) {
	s, srv, opt := setup(t)
	s.enroll = &enrollStub{tok: testTok}
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	c, err := Open(t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	s.response = tokenpoolResp(t, s.master)
	saved := SpawnEnroll
	SpawnEnroll = func() error { c.Enroll(context.Background(), EnrollToken()); return nil }
	t.Cleanup(func() { SpawnEnroll = saved })
	return s, c
}

// The token: the env first (a "${...}" placeholder is none), else the managed files, later drop-ins winning.
func TestEnrollToken(t *testing.T) {
	managed(t, map[string]string{EnrollEnv: testTok}, nil)
	if EnrollToken() != testTok {
		t.Fatal("from the drop-in")
	}
	os.WriteFile(filepath.Join(managedDir(), "managed-settings.json"), []byte(`{"env":{"`+EnrollEnv+`":"ue1_older"}}`), 0o644)
	os.WriteFile(filepath.Join(managedDir(), "managed-settings.d", "zz.json"), []byte(`not json`), 0o644)
	if EnrollToken() != testTok {
		t.Fatal("drop-ins win over managed-settings.json; a broken file is skipped")
	}
	t.Setenv(EnrollEnv, "${user_config.token}")
	if EnrollToken() != testTok {
		t.Fatal("an unexpanded placeholder is not a token")
	}
	t.Setenv(EnrollEnv, "ue1_fromenv")
	if EnrollToken() != "ue1_fromenv" {
		t.Fatal("env first")
	}
}

// Happy path through the hook: the first prompt is held while the computer joins (no prompt, no browser), the next
// one is checked. The managed file cannot turn "allow send anyway" on: only the server's answer can.
func TestEnrollHook(t *testing.T) {
	s, c := enrollClient(t)
	managed(t, map[string]string{EnrollEnv: testTok, "UNDERSEAL_ALLOW_SEND": "1"}, map[string]any{"allowSendAnyway": true})
	join := SpawnEnroll
	SpawnEnroll = func() error { return nil } // the join is running elsewhere: a file read waits for it too
	f := filepath.Join(t.TempDir(), "a.txt")
	os.WriteFile(f, []byte("hello"), 0o644)
	if rd := c.Hook(context.Background(), HookIn{Event: "PreToolUse", ToolName: "Read", ToolInput: ReadInput{FilePath: f}}); rd.HookSpecificOutput == nil ||
		rd.HookSpecificOutput.PermissionDecision != "deny" || !strings.Contains(rd.HookSpecificOutput.PermissionDecisionReason, "joining your organization") {
		t.Fatalf("file read while joining: %+v", rd)
	}
	SpawnEnroll = join
	out := c.Hook(context.Background(), HookIn{Event: "UserPromptSubmit", Prompt: "hello"})
	if out.Decision != "block" || !strings.Contains(out.Reason, "still joining your organization") {
		t.Fatalf("first prompt: %+v", out)
	}
	if s.enroll.calls != 1 || s.puts != 1 || !s.ready || !c.joined() {
		t.Fatalf("join: calls %d puts %d ready %v", s.enroll.calls, s.puts, s.ready)
	}
	g := s.enroll.got
	if g["hostname"] == "" || g["osUser"] == "" || !strings.HasPrefix(g["fp"].(string), "us1:") || g["bytes"].(float64) != float64(len(s.serverKey)) {
		t.Fatalf("enroll request: %v", g)
	}
	if e := c.LastEnroll(); e == nil || !e.OK || !strings.Contains(c.Status().Text(), "Roll out: This computer joined") {
		t.Fatalf("enroll.json / status: %+v", e)
	}
	if c.orgAllows(time.Now()) {
		t.Fatal("the managed file turned send-anyway on")
	}
	out = c.Hook(context.Background(), HookIn{Prompt: "hello again"})
	if out.Decision != "block" || !strings.Contains(out.Reason, "sensitive data") || len(s.reqIDs) != 1 {
		t.Fatalf("checked after joining: %+v", out)
	}
	if msg, err := c.Enroll(context.Background(), testTok); err != nil || !strings.Contains(msg, "already set up") || s.enroll.calls != 1 {
		t.Fatalf("again: %q %v", msg, err)
	}
}

// Each failure: one line, nothing joined, the prompt blocked (fail closed) with that line; a token problem is not
// retried until the admin pushes a new token; a passing one is retried after EnrollRetry.
func TestEnrollFailures(t *testing.T) {
	for _, tc := range []struct {
		status int
		msg    string
		want   string
		retry  bool
	}{
		{401, "enroll_token: this roll out token is not valid", "token on this computer isn't valid", false},
		{401, "enroll_replaced: a newer token exists", "made a new roll out token", false},
		{401, "enroll_off: roll out is off", "turned roll out off", false},
		{409, "enroll_full: at the limit", "limit of computers", false},
		{429, "enroll_busy: too many this hour", "try again in a few minutes", true},
		{503, "unavailable", "the server is restarting or busy", true},
	} {
		t.Run(tc.msg, func(t *testing.T) {
			s, c := enrollClient(t)
			managed(t, map[string]string{EnrollEnv: testTok}, nil)
			s.enroll.status, s.enroll.msg = tc.status, tc.msg
			_, err := c.Enroll(context.Background(), testTok)
			var ee *errEnroll
			if !errors.As(err, &ee) || !strings.Contains(err.Error(), tc.want) || ee.retry != tc.retry || c.joined() {
				t.Fatalf("enroll: %v (retry %v)", err, ee)
			}
			out := c.Hook(context.Background(), HookIn{Prompt: "hello"})
			if out.Decision != "block" || !strings.Contains(out.Reason, "couldn't join your organization") || !strings.Contains(out.Reason, tc.want) {
				t.Fatalf("hook: %+v", out)
			}
			calls := s.enroll.calls
			saved := EnrollRetry
			EnrollRetry = 0
			defer func() { EnrollRetry = saved }()
			c.Hook(context.Background(), HookIn{Prompt: "hello"})
			if retried := s.enroll.calls > calls; retried != tc.retry {
				t.Fatalf("retried %v, want %v", retried, tc.retry)
			}
			if !tc.retry { // the admin pushes the current token: it joins
				calls = s.enroll.calls
				s.enroll.status, s.enroll.tok = 0, "ue1_NewNewNewNew_"+strings.Repeat("z", 32)
				managed(t, map[string]string{EnrollEnv: s.enroll.tok}, nil)
				c.Hook(context.Background(), HookIn{Prompt: "hello"})
				if s.enroll.calls != calls+1 || !c.joined() {
					t.Fatal("new token not tried")
				}
			}
		})
	}
}

// Offline: the join fails as unreachable, the prompt is not sent, and it tries again later.
func TestEnrollOffline(t *testing.T) {
	_, c := enrollClient(t)
	managed(t, map[string]string{EnrollEnv: testTok}, nil)
	t.Setenv("UNDERSEAL_API_URL", "https://127.0.0.1:1")
	c2, err := Open(c.Dir, c.opt)
	if err != nil {
		t.Fatal(err)
	}
	SpawnEnroll = func() error { c2.Enroll(context.Background(), EnrollToken()); return nil }
	c2.Hook(context.Background(), HookIn{Prompt: "hello"})
	out := c2.Hook(context.Background(), HookIn{Prompt: "hello"})
	if out.Decision != "block" || !strings.Contains(out.Reason, "unreachable") || strings.Contains(out.Reason, "send it anyway") {
		t.Fatalf("offline: %+v", out)
	}
}

// A bad token never reaches the server; a computer the person set up in the browser is left as it is; one with a
// key but an unfinished sign-in joins with that key.
func TestEnrollEdges(t *testing.T) {
	s, c := enrollClient(t)
	if _, err := c.Enroll(context.Background(), "nope"); err == nil || s.enroll.calls != 0 {
		t.Fatal("bad token sent")
	}
	if _, err := c.Enroll(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "No roll out token") {
		t.Fatal("no token")
	}
	pv, _ := c.SetupPreview()
	d, err := c.SetupConfirm(pv.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Enroll(context.Background(), testTok); err != nil || c.Status().Fingerprint != d.Fingerprint {
		t.Fatalf("unfinished sign-in: %v", err)
	}

	s2, c2 := ready(t)
	s2.enroll = &enrollStub{tok: testTok}
	if msg, err := c2.Enroll(context.Background(), testTok); err != nil || !strings.Contains(msg, "already set up") || s2.enroll.calls != 0 {
		t.Fatalf("set up already: %q %v", msg, err)
	}
	// a computer without a roll out token: the hook's usual "not set up" (enrollWait stays out of it)
	managed(t, map[string]string{}, nil)
	if err := c2.enrollWait(); err != nil {
		t.Fatal(err)
	}
}
