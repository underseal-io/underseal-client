package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// TestYes: a piped "y" counts however the shell encodes it (Windows PowerShell 5.1 may add a BOM, UTF-16 or CRLF).
func TestYes(t *testing.T) {
	for _, a := range []string{"y\n", "Y\r\n", "yes\n", "\xef\xbb\xbfy\r\n", "\xff\xfey\x00\r\x00\n", "\xfe\xff\x00y\x00\r\x00\n", " y "} {
		if !yes(a) {
			t.Errorf("%q: not yes", a)
		}
	}
	for _, a := range []string{"", "\n", "n\r\n", "\xef\xbb\xbfn\r\n", "\xff\xfen\x00\r\x00\n", "yy\n", "no"} {
		if yes(a) {
			t.Errorf("%q: yes", a)
		}
	}
}

// TestSetupResume: setup that fails at sign-in (the server answers 522) leaves the key; running setup again keeps
// that key and resumes signing in, with no prompt and no manual cleanup. Runs the real binary on the test keyring.
func TestSetupResume(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "underseal")
	if out, err := exec.Command("go", "build", "-tags", "underseal_testring", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(522) }))
	defer srv.Close()
	env := append(os.Environ(), "UNDERSEAL_HOME="+filepath.Join(dir, "home"), "UNDERSEAL_TEST_KEYRING="+filepath.Join(dir, "ring"),
		"UNDERSEAL_API_URL="+srv.URL, "UNDERSEAL_NO_BROWSER=1")
	status := func() int {
		cmd := exec.Command(bin, "status", "--json")
		cmd.Env = env
		out, _ := cmd.CombinedOutput()
		if !strings.Contains(string(out), `"set_up"`) {
			t.Fatalf("status:\n%s", out)
		}
		return cmd.ProcessState.ExitCode()
	}
	if code := status(); code != 1 { // not set up
		t.Fatalf("status before setup: exit %d, want 1", code)
	}
	run := func(stdin string) string {
		cmd := exec.Command(bin, "setup")
		cmd.Env, cmd.Stdin = env, strings.NewReader(stdin)
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	first := run("\xef\xbb\xbfy\r\n") // as PowerShell 5.1 may pipe it
	if !strings.Contains(first, "Created.") || !strings.Contains(first, "522") {
		t.Fatalf("first setup:\n%s", first)
	}
	second := run("")
	if strings.Contains(second, "Allow?") || !strings.Contains(second, "Resuming sign-in") || !strings.Contains(second, "522") {
		t.Fatalf("second setup:\n%s", second)
	}
	fp := func(s string) string { // the key's fingerprint line
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(l, "us1:SHA256:") {
				return l
			}
		}
		return ""
	}
	if f1, f2 := fp(first), fp(second); f1 == "" || f1 != f2 {
		t.Fatalf("the key changed: %q then %q", f1, f2)
	}
	if code := status(); code != 1 { // set up, not signed in
		t.Fatalf("status before sign-in: exit %d, want 1", code)
	}
	if items, _ := filepath.Glob(filepath.Join(dir, "ring", "*", "device-key-*")); len(items) != 1 {
		t.Fatalf("%d device keys in the ring, want 1", len(items))
	}
}

// TestFeedbackCLI: underseal feedback shows exactly what will be sent and sends only on y; with the feedback on stdin
// and no terminal it sends nothing; an answer that is not an option is refused before anything is asked or sent.
func TestFeedbackCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "underseal")
	if out, err := exec.Command("go", "build", "-tags", "underseal_testring", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(522) }))
	defer srv.Close()
	env := append(os.Environ(), "UNDERSEAL_HOME="+filepath.Join(dir, "home"), "UNDERSEAL_TEST_KEYRING="+filepath.Join(dir, "ring"),
		"UNDERSEAL_API_URL="+srv.URL, "UNDERSEAL_NO_BROWSER=1")
	run := func(stdin string, args ...string) (string, int) {
		cmd := exec.Command(bin, append([]string{"feedback"}, args...)...)
		cmd.Env, cmd.Stdin = env, strings.NewReader(stdin)
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}
	const fb = `{"name":"billing","question":{"type":"noul","instructions":"Is this about billing?"},"answer":"yes","correct":"no","note":"shipping"}`
	out, code := run("n\n", "--json", fb)
	if code != 0 || !strings.Contains(out, `question: {"instructions":"Is this about billing?","name":"billing","type":"noul"}`) ||
		!strings.Contains(out, "correct answer: no") || !strings.Contains(out, "Sending feedback sends this question and your note in a form the Underseal team can read.\n\nSend? [y/N]") || !strings.Contains(out, "Not sent.") {
		t.Fatalf("no (exit %d):\n%s", code, out)
	}
	if out, code = run("y\n", "--json", fb); code != 1 || !strings.Contains(out, "not signed in") || strings.Contains(out, "Thanks") {
		t.Fatalf("yes, not set up (exit %d):\n%s", code, out)
	}
	if out, code = run(fb); code != 1 || !strings.Contains(out, "Not sent: run underseal feedback in a terminal") {
		t.Fatalf("stdin (exit %d):\n%s", code, out)
	}
	if out, code = run("y\n", "--json", strings.Replace(fb, `"correct":"no"`, `"correct":"maybe"`, 1)); code != 1 || strings.Contains(out, "Send?") {
		t.Fatalf("not an option (exit %d):\n%s", code, out)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d requests to the server", n)
	}
}
