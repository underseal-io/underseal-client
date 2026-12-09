//go:build grok_e2e && underseal_testring

package client

// TestGrokE2E (opt-in): the plugin, installed the Claude Code way, in a real xAI Grok Build (headless `grok -p`), the
// hook binary built from this tree, against the test stub API (canned FHE answers) and a stub model endpoint; no
// account, no network. A flagged prompt is blocked before the model sees it, the same prompt again goes through (send
// anyway), a clean prompt goes through, and a Read of a flagged file is denied. Run:
//
//	UNDERSEAL_GROK=$(command -v grok) UNDERSEAL_TEST_KEYRING=$(mktemp -d) \
//	  go test -tags 'grok_e2e underseal_testring' -run TestGrokE2E ./client/

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGrokE2E(t *testing.T) {
	grok, ring := os.Getenv("UNDERSEAL_GROK"), os.Getenv("UNDERSEAL_TEST_KEYRING")
	if grok == "" || ring == "" {
		t.Skip("set UNDERSEAL_GROK and UNDERSEAL_TEST_KEYRING")
	}
	tmp := t.TempDir()
	// the API stub and a client set up against it; its key is in the test keyring the hook binary reads too
	s, srv, opt := setup(t)
	opt.Keyring = nil
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	home := filepath.Join(tmp, "underseal")
	c, err := Open(home, opt)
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
	if si, err := c.StartSignIn(); err != nil || si.Wait() != nil {
		t.Fatal("sign-in", err)
	}
	flagged := tokenpoolResp(t, s.master)
	_, lim := skew(t, flagged, 0, 0)
	clean, _ := skew(t, flagged, 0, -lim/4)
	s.response = clean
	if out := c.Hook(context.Background(), HookIn{Event: "UserPromptSubmit", Prompt: "calibration"}); out.Decision != "" {
		t.Fatalf("the clean answer flags: %+v", out)
	}
	ca := filepath.Join(tmp, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)

	// the plugin as Claude Code installs it, with this tree's binary
	plug := filepath.Join(tmp, "home", ".claude", "plugins", "cache", "underseal", "underseal", "1.0.0")
	os.MkdirAll(filepath.Dir(plug), 0o700)
	if out, err := exec.Command("cp", "-R", "../plugin", plug).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v %s", err, out)
	}
	bin := filepath.Join(plug, "server", "bin", "underseal-"+runtime.GOOS+"-"+runtime.GOARCH)
	if out, err := exec.Command("go", "build", "-tags", "underseal_testring", "-o", bin, "../cmd/underseal").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	writeJSON(filepath.Join(tmp, "home", ".claude", "plugins", "installed_plugins.json"), map[string]any{"version": 2,
		"plugins": map[string]any{"underseal@underseal": []any{map[string]any{"scope": "user", "installPath": plug, "version": "1.0.0"}}}})
	writeJSON(filepath.Join(tmp, "home", ".claude", "settings.json"), map[string]any{"enabledPlugins": map[string]bool{"underseal@underseal": true}})
	os.MkdirAll(filepath.Join(tmp, "home", ".grok"), 0o700)
	os.WriteFile(filepath.Join(tmp, "home", ".grok", "config.toml"), []byte("[model.stub-model]\napi_backend = \"chat_completions\"\n"), 0o600)

	// the model stub: records each user turn; asked to read a file, it calls Read once
	proj := filepath.Join(tmp, "proj")
	os.MkdirAll(proj, 0o700)
	secret := filepath.Join(proj, "notes.txt")
	os.WriteFile(secret, []byte("SSN 078-05-1120"), 0o600)
	var mu sync.Mutex
	var seen, toolResults []string
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/models"):
			json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []any{map[string]any{"id": "stub-model", "object": "model"}}})
			return
		case r.Method == "GET":
			json.NewEncoder(w).Encode(map[string]any{"acls": []string{"api-key:model:*", "api-key:endpoint:*"}})
			return
		}
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
			Tools []any `json:"tools"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &req)
		last := req.Messages[len(req.Messages)-1]
		text := fmt.Sprint(last.Content)
		delta := map[string]any{"role": "assistant", "content": "STUB-REPLY"}
		if len(req.Tools) > 0 { // the session turn (not the title)
			mu.Lock()
			if last.Role == "user" {
				seen = append(seen, text)
				if strings.Contains(text, "READ-NOTES") {
					args, _ := json.Marshal(map[string]string{"path": secret, "file_path": secret})
					delta = map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"index": 0, "id": "call1", "type": "function",
						"function": map[string]any{"name": "Read", "arguments": string(args)}}}}
				}
			} else if last.Role == "tool" {
				toolResults = append(toolResults, text)
			}
			mu.Unlock()
		}
		w.Header().Set("content-type", "text/event-stream")
		for _, ch := range []map[string]any{{"index": 0, "delta": delta}, {"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}} {
			b, _ := json.Marshal(map[string]any{"id": "c1", "object": "chat.completion.chunk", "model": "stub-model", "choices": []any{ch}})
			fmt.Fprintf(w, "data: %s\n\n", b)
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer model.Close()

	run := func(prompt string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, grok, "--no-auto-update", "--trust", "--always-approve", "-p", prompt, "--output-format", "json")
		cmd.Dir = proj
		cmd.Env = append(os.Environ(), "HOME="+filepath.Join(tmp, "home"), "XAI_API_KEY=xai-stub", "GROK_DEFAULT_MODEL=stub-model",
			"GROK_XAI_API_BASE_URL="+model.URL+"/v1", "GROK_MODELS_BASE_URL="+model.URL+"/v1",
			"UNDERSEAL_HOME="+home, "UNDERSEAL_CA_FILE="+ca, "UNDERSEAL_NO_BROWSER=1")
		out, _ := cmd.CombinedOutput()
		t.Logf("grok -p %q:\n%s", prompt, out)
		return string(out)
	}
	reached := func(sub string) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, p := range seen {
			if strings.Contains(p, sub) {
				return true
			}
		}
		return false
	}

	const sens = "my SSN is 078-05-1120, file my taxes"
	s.response = flagged
	out := run(sens)
	if reached(sens) || !strings.Contains(out, "Underseal blocked this: sensitive data in your prompt (category 0). Edit it, or send it again unchanged to send anyway.") {
		t.Fatalf("flagged prompt not blocked:\n%s", out)
	}
	if out = run(sens); !reached(sens) || !strings.Contains(out, "STUB-REPLY") {
		t.Fatalf("the same prompt again did not go through:\n%s", out)
	}
	s.response = clean
	if out = run("rename foo to bar in utils.py"); !reached("rename foo to bar") || !strings.Contains(out, "STUB-REPLY") {
		t.Fatalf("clean prompt did not go through:\n%s", out)
	}
	s.response = flagged
	run("READ-NOTES please") // the prompt itself is flagged too: send it anyway, then the Read is checked
	run("READ-NOTES please")
	mu.Lock()
	defer mu.Unlock()
	if len(toolResults) != 1 || !strings.Contains(toolResults[0], "Underseal blocked reading "+secret) || strings.Contains(toolResults[0], "078-05") {
		t.Fatalf("Read not denied: %q", toolResults)
	}
}
