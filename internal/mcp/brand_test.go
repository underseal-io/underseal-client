package mcp

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"underseal.dev/client/client"
)

// TestCheckResult: a sealed, answered check starts with the lock line, ends with the Ellie version and the feedback
// line, and shows no
// meter (cost, tokens, windows) and no crypto detail (bytes, TLS group),
// in its text or its structured content; a key change, an error or an answer out of range starts "Underseal: not
// checked:" and never carries the lock.
func TestCheckResult(t *testing.T) {
	p := 0.9
	d := &client.Decision{Model: "ellie", Answers: map[string]client.Answer{"billing": {Noul: &p}},
		Usage: client.Usage{Tokens: 62, Cost: "0.000341"},
		Info:  client.Info{Version: "1.0.0", Windows: 2, RequestB: 184712, TLSGroup: "X25519MLKEM768"}}
	text, data, err := checkResult(d, nil, nil)
	sd, _ := json.Marshal(data)
	if err != nil || !strings.HasPrefix(text, Sealed+"\n{") || !strings.Contains(text, `"noul": 0.9`) || !strings.HasSuffix(text, "}\nEllie 1.0.0\n"+WrongAnswer) {
		t.Fatalf("answered: %v\n%s", err, text)
	}
	for _, m := range []string{"cost", "0.000341", "$", "token", "62", "window", "bytes", "184712", "tls", "x25519"} {
		if strings.Contains(strings.ToLower(text), m) || strings.Contains(strings.ToLower(string(sd)), m) {
			t.Fatalf("the meter (%q) in the result:\n%s\n%s", m, text, sd)
		}
	}
	for name, c := range map[string]struct {
		d     *client.Decision
		alert *client.KeyChange
		err   error
	}{
		"key change":   {nil, &client.KeyChange{Reason: "another key"}, nil},
		"error":        {nil, nil, errors.New("Underseal isn't set up on this computer")},
		"out of range": {d, nil, errors.New(`answer "billing" out of range`)},
	} {
		text, _, err := checkResult(c.d, c.alert, c.err)
		if err == nil || !strings.HasPrefix(err.Error(), NotChecked) || strings.Contains(text+err.Error(), "\U0001F512") {
			t.Fatalf("%s: %v\n%s", name, err, text)
		}
	}
}

// TestToolNames: the tools are named plainly under the server "underseal" (a client shows underseal / check), each
// with an "Underseal ..." title, also as the annotations title.
func TestToolNames(t *testing.T) {
	want := map[string]string{"setup": "Underseal setup", "check": "Underseal check", "check_file": "Underseal file check",
		"status": "Underseal status", "verify": "Underseal verify", "feedback": "Underseal feedback"}
	got := map[string]string{}
	for _, tl := range tools() {
		name, title := tl["name"].(string), tl["title"].(string)
		if a, _ := tl["annotations"].(map[string]any); a["title"] != title {
			t.Fatalf("%s: annotations %v", name, tl["annotations"])
		}
		got[name] = title
	}
	if len(got) != len(want) {
		t.Fatalf("tools %v", got)
	}
	for n, ti := range want {
		if got[n] != ti {
			t.Fatalf("tools %v; want %v", got, want)
		}
	}
}
