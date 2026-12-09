package mcp

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"underseal.dev/client/client"
	"underseal.dev/client/internal/keystore/keystoretest"
)

type session struct {
	t   *testing.T
	in  *io.PipeWriter
	out *bufio.Reader
	id  int
}

func start(t *testing.T, caps string) *session { return startAs(t, caps, false) }

func startAs(t *testing.T, caps string, plugin bool) *session {
	c, err := client.Open(t.TempDir(), client.Options{Keyring: &keystoretest.Mem{}, NoBrowser: true})
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := New(c, outW)
	srv.Plugin = plugin
	go func() { srv.Serve(inR); outW.Close() }()
	s := &session{t: t, in: inW, out: bufio.NewReader(outR)}
	r := s.call("initialize", `{"protocolVersion":"2025-06-18","capabilities":`+caps+`,"clientInfo":{"name":"t","version":"0"}}`)
	if !strings.Contains(string(r), `"protocolVersion":"2025-06-18"`) {
		t.Fatalf("initialize %s", r)
	}
	s.in.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"))
	return s
}

func (s *session) read() msg {
	line, err := s.out.ReadBytes('\n')
	if err != nil {
		s.t.Fatal(err)
	}
	var m msg
	json.Unmarshal(line, &m)
	return m
}

func (s *session) send(id int, method, params string) {
	s.in.Write([]byte(`{"jsonrpc":"2.0","id":` + itoa(id) + `,"method":"` + method + `","params":` + params + "}\n"))
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func (s *session) call(method, params string) json.RawMessage {
	s.id++
	s.send(s.id, method, params)
	m := s.read()
	if m.Error != nil {
		s.t.Fatalf("%s: %s", method, m.Error.Message)
	}
	return m.Result
}

type toolResult struct {
	Content []struct{ Text string } `json:"content"`
	IsError bool                    `json:"isError"`
	Data    map[string]any          `json:"structuredContent"`
}

func (s *session) tool(name, args string) toolResult {
	var r toolResult
	json.Unmarshal(s.call("tools/call", `{"name":"`+name+`","arguments":`+args+`}`), &r)
	return r
}

// TestPluginTools: the plugin's server lists and calls only setup, status and verify (no check).
func TestPluginTools(t *testing.T) {
	s := startAs(t, `{}`, true)
	var tl struct{ Tools []struct{ Name string } }
	json.Unmarshal(s.call("tools/list", `{}`), &tl)
	names := []string{}
	for _, x := range tl.Tools {
		names = append(names, x.Name)
	}
	if strings.Join(names, " ") != "setup status verify" {
		t.Fatalf("tools %v", names)
	}
	if r := s.tool("check", `{"state":{"text":"t"},"questions":{}}`); !r.IsError || !strings.Contains(r.Content[0].Text, "unknown tool") {
		t.Fatalf("check in the plugin: %+v", r)
	}
}

func TestConfirmTokenPath(t *testing.T) {
	s := start(t, `{}`)
	var tl struct{ Tools []struct{ Name string } }
	json.Unmarshal(s.call("tools/list", `{}`), &tl)
	names := []string{}
	for _, x := range tl.Tools {
		names = append(names, x.Name)
	}
	if strings.Join(names, " ") != "setup check check_file status verify feedback" {
		t.Fatalf("tools %v", names)
	}
	list := string(s.call("tools/list", `{}`))
	for _, want := range []string{`"state"`, `"questions"`, `"model"`, `"enum":["choice","score","noul"]`} {
		if !strings.Contains(list, want) {
			t.Fatalf("check schema lacks %s", want)
		}
	}
	// decide before setup: refused, never sets up by itself
	r := s.tool("check", `{"state":{"text":"t"},"questions":{"q":{"type":"choice","instructions":"q?","criteria":{"a":"","b":""}}}}`)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "not set up") {
		t.Fatalf("decide before setup: %+v", r)
	}
	// a bad question is named before anything else
	r = s.tool("check", `{"state":{"text":"t"},"questions":{"q":{"type":"rank","instructions":"q?"}}}`)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "req_qtype") {
		t.Fatalf("bad type: %+v", r)
	}
	r = s.tool("setup", `{}`)
	tok, _ := r.Data["confirm_token"].(string)
	if tok == "" || !strings.Contains(r.Content[0].Text, "[UNDERSEAL KEY]") || !strings.Contains(r.Content[0].Text, "never leaves this machine") {
		t.Fatalf("preview: %+v", r)
	}
	if st := s.tool("status", `{}`); !strings.Contains(st.Content[0].Text, "not set up") {
		t.Fatalf("preview created a key: %s", st.Content[0].Text)
	}
	r = s.tool("setup", `{"confirm_token":"`+tok+`"}`)
	if r.IsError || !strings.Contains(r.Content[0].Text, "was created") {
		t.Fatalf("confirm: %+v", r)
	}
	st := s.tool("status", `{}`)
	if !strings.Contains(st.Content[0].Text, "[UNDERSEAL KEY]") || !strings.Contains(st.Content[0].Text, "us1:SHA256:") {
		t.Fatalf("status %s", st.Content[0].Text)
	}
	t.Log(st.Content[0].Text)
}

func TestElicitationPath(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(522) }))
	defer api.Close()
	t.Setenv("UNDERSEAL_API_URL", api.URL) // sign-in after Allow must not reach the real API (its answer time is not ours)
	for _, allow := range []bool{false, true} {
		s := start(t, `{"elicitation":{}}`)
		s.id++
		s.send(s.id, "tools/call", `{"name":"setup","arguments":{}}`)
		m := s.read() // the server asks the user
		if m.Method != "elicitation/create" || !strings.Contains(string(m.Params), "UNDERSEAL KEY") {
			t.Fatalf("expected elicitation, got %+v", m)
		}
		ans := `{"action":"decline"}`
		if allow {
			ans = `{"action":"accept","content":{"allow":true}}`
		}
		s.in.Write([]byte(`{"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":` + ans + "}\n"))
		done := make(chan msg, 1)
		go func() { done <- s.read() }()
		select {
		case m = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("no tool result")
		}
		var r toolResult
		json.Unmarshal(m.Result, &r)
		st := s.tool("status", `{}`).Content[0].Text
		if allow != strings.Contains(st, "us1:SHA256:") {
			t.Fatalf("allow=%v: %s / %s", allow, r.Content[0].Text, st)
		}
	}
}

// TestRecover: a panic inside one request answers an internal error and the server keeps serving.
func TestRecover(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { New(nil, outW).Serve(inR); outW.Close() }() // nil client: any tool call panics
	s := &session{t: t, in: inW, out: bufio.NewReader(outR)}
	s.id++
	s.send(s.id, "tools/call", `{"name":"status","arguments":{}}`)
	if m := s.read(); m.Error == nil || m.Error.Code != -32603 {
		t.Fatalf("want an internal error, got %+v", m)
	}
	s.call("ping", `{}`)
}

// TestCancelled: notifications/cancelled ends an in-flight tool call (here: setup waiting for the user's
// answer); it gets no reply, nothing is created, and the server keeps serving. An unknown id is ignored.
func TestCancelled(t *testing.T) {
	s := start(t, `{"elicitation":{}}`)
	s.id++
	s.send(s.id, "tools/call", `{"name":"setup","arguments":{}}`)
	if m := s.read(); m.Method != "elicitation/create" {
		t.Fatalf("expected elicitation, got %+v", m)
	}
	s.in.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":999}}` + "\n"))
	s.in.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId": ` + itoa(s.id) + `,"reason":"user"}}` + "\n"))
	done := make(chan json.RawMessage, 1)
	go func() { done <- s.call("ping", `{}`) }() // the next message must be ping's answer, not the cancelled call's
	select {
	case r := <-done:
		if string(r) != "{}" {
			t.Fatalf("after cancel: %s", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer after cancel")
	}
	// a late Allow for the cancelled question is void: no key, no reply
	s.in.Write([]byte(`{"jsonrpc":"2.0","id":"us-1","result":{"action":"accept","content":{"allow":true}}}` + "\n"))
	if st := s.tool("status", `{}`).Content[0].Text; strings.Contains(st, "us1:SHA256:") {
		t.Fatalf("a key was created: %s", st)
	}
}
