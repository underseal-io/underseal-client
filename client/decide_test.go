package client

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"strings"
	"testing"

	"underseal.dev/client/internal/ckks"
)

// TestCanonicalJSON: sorted keys at every depth, no whitespace, UTF-8 kept as is (no HTML or \u escapes), only '"',
// '\' and control characters escaped, number text kept; duplicate keys, invalid UTF-8 and trailing data refused.
func TestCanonicalJSON(t *testing.T) {
	for in, want := range map[string]string{
		`{ "b": 1, "a": {"z": [3, 2.50, -1e3], "y": null}, "é": true }`: `{"a":{"y":null,"z":[3,2.50,-1e3]},"b":1,"é":true}`,
		`{"t": "<a> & 'b' «café» 😀"}`:                                   `{"t":"<a> & 'b' «café» 😀"}`,
		`{"t": "q\"\\ \n\t\u0001 /"}`:                                   `{"t":"q\"\\ \n\t\u0001` + " " + `/"}`,
		`{"Z": 1, "a": 2, "ä": 3, "B": 4}`:                              `{"B":4,"Z":1,"a":2,"ä":3}`,
		`[]`:                                                            `[]`,
	} {
		got, err := CanonicalJSON(json.RawMessage(in))
		if err != nil || string(got) != want {
			t.Errorf("%s: %s %v, want %s", in, got, err, want)
		}
	}
	if got, _ := CanonicalJSON(map[string]any{"text": "a<b>&c", "n": 2}); string(got) != `{"n":2,"text":"a<b>&c"}` {
		t.Errorf("Go value: %s", got)
	}
	for _, bad := range []string{`{"a":1,"a":2}`, "{\"a\":\"\xff\"}", `{"a":1} x`, `{"a":`, ``} {
		if _, err := CanonicalJSON(json.RawMessage(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, _, err := stateBytes(json.RawMessage(`{"x":`)); err == nil {
		t.Error("a state that is not JSON accepted")
	}
}

// TestQuestionChecks: each question check names its code and question; good questions come back in name order with
// the server's option order (choice keys sorted bytewise; score levels as given; noul yes, no).
func TestQuestionChecks(t *testing.T) {
	ok := Question{Type: TypeNoul, Instructions: "q?"}
	two := map[string]string{"a": "", "b": ""}
	many := map[string]string{}
	for i := range MaxOptions + 1 {
		many[strings.Repeat("o", i+1)] = ""
	}
	tooMany := map[string]Question{}
	for i := range MaxQuestions + 1 {
		tooMany[strings.Repeat("q", i+1)] = ok
	}
	for name, tc := range map[string]struct {
		qs         map[string]Question
		check, qid string
	}{
		"none":         {map[string]Question{}, "req_questions", ""},
		"too many":     {tooMany, "req_questions", ""},
		"too long":     {map[string]Question{"q": {Type: TypeNoul, Instructions: strings.Repeat("x", 4*MaxQuestionTokens+1)}}, "req_questions", ""},
		"bad name":     {map[string]Question{"a b": ok}, "req_qname", "a b"},
		"long name":    {map[string]Question{strings.Repeat("n", 65): ok}, "req_qname", strings.Repeat("n", 65)},
		"bad type":     {map[string]Question{"q": {Type: "rank", Instructions: "q?"}}, "req_qtype", "q"},
		"no instr":     {map[string]Question{"q": {Type: TypeNoul}}, "req_criteria", "q"},
		"one option":   {map[string]Question{"q": {Type: TypeChoice, Instructions: "q?", Criteria: map[string]string{"a": ""}}}, "req_criteria", "q"},
		"256 options":  {map[string]Question{"q": {Type: TypeChoice, Instructions: "q?", Criteria: many}}, "req_criteria", "q"},
		"list choice":  {map[string]Question{"q": {Type: TypeChoice, Instructions: "q?", Criteria: []string{"a", "b"}}}, "req_criteria", "q"},
		"one level":    {map[string]Question{"q": {Type: TypeScore, Instructions: "q?", Criteria: []string{"a"}}}, "req_criteria", "q"},
		"11 levels":    {map[string]Question{"q": {Type: TypeScore, Instructions: "q?", Criteria: strings.Split("abcdefghijk", "")}}, "req_criteria", "q"},
		"noul options": {map[string]Question{"q": {Type: TypeNoul, Instructions: "q?", Criteria: two}}, "req_criteria", "q"},
		"noul list":    {map[string]Question{"q": {Type: TypeNoul, Instructions: "q?", Criteria: []string{"y", "n"}}}, "req_criteria", "q"},
		"noul true":    {map[string]Question{"q": {Type: TypeNoul, Instructions: "q?", Criteria: map[string]string{"true": "y"}}}, "req_criteria", "q"},
		"noul blank":   {map[string]Question{"q": {Type: TypeNoul, Instructions: "q?", Criteria: map[string]string{"true": "y", "false": " "}}}, "req_criteria", "q"},
		"noul extra":   {map[string]Question{"q": {Type: TypeNoul, Instructions: "q?", Criteria: map[string]string{"true": "y", "false": "n", "maybe": "m"}}}, "req_criteria", "q"},
		"noul keys":    {map[string]Question{"q": {Type: TypeNoul, Instructions: "q?", Criteria: map[string]string{"yes": "y", "no": "n"}}}, "req_criteria", "q"},
	} {
		_, err := checkQuestions(tc.qs)
		var qe *QuestionError
		if !errors.As(err, &qe) || qe.Check != tc.check || qe.Question != tc.qid || !strings.Contains(err.Error(), tc.check) {
			t.Errorf("%s: %v, want %s on %q", name, err, tc.check, tc.qid)
		}
	}
	var raw map[string]Question // criteria as JSON decodes them (the MCP tool and the CLI)
	json.Unmarshal([]byte(`{"z":{"type":"noul","instructions":"n?","criteria":null},"c":{"type":"choice","instructions":"c?",`+
		`"criteria":{"b":"bee","a":""}},"s":{"type":"score","instructions":"s?","criteria":["low","high"]}}`), &raw)
	qs, err := checkQuestions(raw)
	if err != nil || len(qs) != 3 || qs[0].name != "c" || qs[1].name != "s" || qs[2].name != "z" ||
		strings.Join(qs[0].options, ",") != "a,b" || strings.Join(qs[0].texts, ",") != "a,b: bee" ||
		strings.Join(qs[1].options, ",") != "low,high" || strings.Join(qs[2].options, ",") != "yes,no" {
		t.Fatalf("%v %+v", err, qs)
	}
	for _, m := range []string{"nope", "sensitive"} { // only Ellie is named: ellie, ellie-<version>
		if err := checkModel(m); err == nil || !strings.Contains(err.Error(), "req_model") || strings.Contains(err.Error(), "plan") {
			t.Fatalf("model %s: %v", m, err)
		}
	}
	for _, m := range []string{"", "ellie", "ellie-1.0.0"} {
		if err := checkModel(m); err != nil {
			t.Fatalf("model %s: %v", m, err)
		}
	}
}

// TestQuestionBlockVector: the question block is byte-identical to the reference block in vectors/pqc.json (sorted
// keys, no whitespace, UTF-8 kept as is).
func TestQuestionBlockVector(t *testing.T) {
	b, err := os.ReadFile("../vectors/pqc.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Block struct {
			Model     string              `json:"model"`
			Questions map[string]Question `json:"questions"`
		} `json:"block"`
		JSON string `json:"block_json"`
	}
	json.Unmarshal(b, &v)
	qs, err := checkQuestions(v.Block.Questions)
	if err != nil {
		t.Fatal(err)
	}
	if got := questionBlock(v.Block.Model, qs); string(got) != v.JSON {
		t.Fatalf("block %s\nwant  %s", got, v.JSON)
	}
}

// TestAnswerMath: probabilities are the softmax of the 2-decimal scores (sum ~1, 4 decimals); choice is the top
// option with its probability as confidence; score is the expected level, 1-based, 2 decimals, with its legend; noul
// is P(yes); an answer with categories carries them (sigmoid P, flagged at score >= 0) and cannot answer a score.
func TestAnswerMath(t *testing.T) {
	qs, _ := checkQuestions(map[string]Question{
		"c": {Type: TypeChoice, Instructions: "c?", Criteria: map[string]string{"a": "", "b": "", "c": ""}},
		"s": {Type: TypeScore, Instructions: "s?", Criteria: []string{"low", "mid", "high"}},
		"n": {Type: TypeNoul, Instructions: "n?"},
	})
	ch, nl, sc := qs[0], qs[1], qs[2]
	z := []float64{0.123456, 2.004, -1}
	a := optionAnswer(ch, z)
	e := []float64{math.Exp(0.12), math.Exp(2), math.Exp(-1)}
	s := e[0] + e[1] + e[2]
	sum := 0.0
	for _, p := range a.Probabilities {
		sum += p
	}
	if a.Choice != "b" || *a.Confidence != round4(e[1]/s) || a.Probabilities["a"] != round4(e[0]/s) || math.Abs(sum-1) > 2e-4 {
		t.Fatalf("choice %+v", a)
	}
	a = optionAnswer(sc, z)
	if want := Round2((e[0] + 2*e[1] + 3*e[2]) / s); *a.Score != want || a.Legend["1"] != "low" || a.Legend["3"] != "high" ||
		len(a.Legend) != 3 || a.Choice != "" || a.Confidence != nil {
		t.Fatalf("score %+v, want %v", a, want)
	}
	a = optionAnswer(nl, []float64{1.5, -0.5})
	if *a.Noul != round4(1/(1+math.Exp(-2))) || a.Probabilities != nil {
		t.Fatalf("noul %+v", a)
	}
	if a := optionAnswer(nl, []float64{0, 0}); *a.Noul != 0.5 {
		t.Fatalf("even noul %v", *a.Noul)
	}
	resp := &ckks.Response{Cats: []string{"c0", "c1"}, Names: []string{"card", "ssn"}}
	a = categoryAnswer(nl, resp, []float64{0.7, -2})
	if *a.Noul != round4(sigmoid(0.7)) || !a.Categories["c0"].Flagged || a.Categories["c1"].Flagged ||
		a.Categories["c1"].P != round4(sigmoid(-2)) || strings.Join(a.Flagged(), ",") != "card" {
		t.Fatalf("category noul %+v", a)
	}
	if a := categoryAnswer(ch, resp, []float64{-0.3, -2}); a.Choice != "c0" || a.Flagged() != nil || a.Noul != nil {
		t.Fatalf("category choice %+v", a)
	}
	if a := categoryAnswer(sc, resp, []float64{1, 2}); a.Error == "" || a.Categories != nil {
		t.Fatalf("category score %+v", a)
	}
}

// TestDecisionErrors: a 400 names its check and question; a 403 safety refusal is a safety error (never a key or
// account problem); an answer the header marks failed is that answer's {"error"}, the others read.
func TestDecisionErrors(t *testing.T) {
	s, c := ready(t)
	qs := map[string]Question{"billing": billing["billing"], "other": {Type: TypeNoul, Instructions: "Other?"}}
	s.fail, s.failMsg, s.failCheck, s.failQuestion = 400, "criteria is not 2 to max_options options", "req_criteria", "other"
	_, _, err := c.Decide(context.Background(), "", txt("x"), qs)
	var qe *QuestionError
	if !errors.As(err, &qe) || qe.Check != "req_criteria" || qe.Question != "other" ||
		!strings.Contains(err.Error(), `question "other"`) {
		t.Fatalf("400: %v", err)
	}
	s.fail, s.failMsg, s.failCheck, s.failQuestion = 403, "refused", "safety", "billing"
	_, _, err = c.Decide(context.Background(), "", txt("x"), qs)
	if !refused(err) {
		t.Fatalf("403 safety: %v", err)
	}
	if cause, fix := FailReason(err); !strings.Contains(cause, `refused for safety (question "billing")`) || !strings.Contains(fix, "can't be sent") {
		t.Fatalf("%q %q", cause, fix)
	}
	s.fail, s.failCheck, s.failQuestion = 0, "", ""
	s.answerErr = map[string]string{"other": "could not answer"}
	d, _, err := c.Decide(context.Background(), "", txt("x"), qs)
	if err != nil || d.Answers["other"].Error != "could not answer" || d.Answers["billing"].Noul == nil {
		t.Fatalf("answer error: %v %+v", err, d)
	}
}

// TestHookSafety: a 403 safety refusal blocks the prompt and denies the read, naming the question, and is never
// offered or sent anyway, even with the organization's "allow sending unchecked prompts" on.
func TestHookSafety(t *testing.T) {
	s, c := readyAllow(t, "1")
	noSleep(t)
	s.fail, s.failMsg, s.failCheck, s.failQuestion = 403, "refused", "safety", HookQuestionName
	in := HookIn{Prompt: "a question", Cwd: t.TempDir()}
	for range 3 {
		if out := c.Hook(context.Background(), in); out.Decision != "block" || !strings.Contains(out.Reason, "refused for safety") ||
			strings.Contains(out.Reason, "anyway") || out.SystemMessage != "" {
			t.Fatalf("prompt: %+v", out)
		}
	}
	p := t.TempDir() + "/f.txt"
	os.WriteFile(p, []byte("some text"), 0o600)
	out := c.Hook(context.Background(), readIn(p, nil, nil))
	if !denied(out) || !strings.Contains(out.HookSpecificOutput.PermissionDecisionReason, "refused for safety") {
		t.Fatalf("read: %+v %+v", out, out.HookSpecificOutput)
	}
}

// TestNoulCriteria: a noul may carry {"true": text, "false": text} (the server's rule, front decisions.go): its options
// stay yes, no; the two texts are what the model reads, billed, and sent in the question block (and in feedback); a
// bare noul and a choice are as before.
func TestNoulCriteria(t *testing.T) {
	var raw map[string]Question
	if err := json.Unmarshal([]byte(`{"a":{"type":"noul","instructions":"is it a refund?","criteria":{"true":"asks for money back","false":"anything else"}},`+
		`"b":{"type":"noul","instructions":"is it?"},"c":{"type":"choice","instructions":"tone","criteria":{"calm":"","angry":"raised voice"}}}`), &raw); err != nil {
		t.Fatal(err)
	}
	qs, err := checkQuestions(raw)
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := qs[0], qs[1], qs[2]
	if strings.Join(a.options, ",") != "yes,no" || strings.Join(a.texts, "|") != "asks for money back|anything else" ||
		strings.Join(b.texts, ",") != "yes,no" || b.desc != nil {
		t.Fatalf("noul: %+v %+v", a, b)
	}
	if strings.Join(c.options, ",") != "angry,calm" || strings.Join(c.texts, "|") != "angry: raised voice|calm" {
		t.Fatalf("choice: %+v", c)
	}
	if a.tokens() != (len(a.instr)+len("asks for money back")+len("anything else")+TokenBytes-1)/TokenBytes ||
		b.tokens() != (len(b.instr)+TokenBytes-1)/TokenBytes {
		t.Fatalf("tokens %d %d", a.tokens(), b.tokens())
	}
	want := `{"questions":{"a":{"criteria":{"false":"anything else","true":"asks for money back"},"instructions":"is it a refund?","type":"noul"},` +
		`"b":{"instructions":"is it?","type":"noul"},"c":{"criteria":{"angry":"raised voice","calm":""},"instructions":"tone","type":"choice"}}}`
	if got := string(questionBlock("", qs)); got != want {
		t.Fatalf("question block\n%s\nwant\n%s", got, want)
	}
}
