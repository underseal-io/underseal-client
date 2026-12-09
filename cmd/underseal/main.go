// Command underseal is the Underseal client: `underseal mcp` (the MCP server Claude launches), `underseal status`,
// `underseal setup [--server-key-file <file>]` (interactive: asks before creating the key, then the browser approval
// or, with the flag, the server key written for upload in the console), `underseal signin`,
// `underseal reset`, `underseal decide`, `underseal review status <id>`, `underseal verify`, `underseal check`,
// `underseal version`.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"time"

	"underseal.dev/client/client"
	"underseal.dev/client/internal/ckks"
	"underseal.dev/client/internal/mcp"
	"underseal.dev/client/internal/pqc"
)

const usage = `usage: underseal <command>

  mcp       run the MCP server on stdin/stdout (Claude starts this); --plugin: the Claude Code plugin's tools only
            (setup, status, verify)
  status    show this device's key image, where it lives and the last TLS group
  setup     create this device's key (shows its image and asks first), then approve it in the browser
            [--server-key-file <file>] for a computer that cannot open the console: write only the server key
            (it cannot decrypt) to <file> and upload it in the console with the code shown
  signin    approve this device's key in the browser again (after a revoke or a new key plan)
            [--server-key-file <file>] as for setup
  reset     delete this device's key (no recovery; set up a new one after)
  enroll    join your organization with its roll out token (from your device manager; no browser, no prompt)
            [--kick] start it in the background if this computer has a token and is not set up (session start)
  hook      the plugin's hook (Claude Code and Codex run this): checks the prompt and its @-files, and each file Claude reads, blocks on sensitive data
  decide    answer named questions about a state under encryption (POST /api/decisions); reads
            {"model"?, "state": {...}, "questions": {"<name>": {"type", "instructions", "criteria"?}}} from stdin,
            or [--json '<request>']; type choice (criteria {option: description}), score (criteria [level, ...],
            2 to 10, lowest first) or noul (yes/no; criteria absent or {"true": text, "false": text}). e.g.
            echo '{"state":{"text":"I was charged twice"},"questions":{"billing":{"type":"noul","instructions":"Is this about billing?"}}}' | underseal decide
            a question refused for safety may be offered for review: in a terminal it asks "Send this question to
            Underseal for review?" and sends only the question (never the state) on yes.
            One state per call, never split: to check several texts, call decide once per text. A state over the
            server's limit is refused here, before it is encrypted, with its size and the limit in text bytes. The
            limit (the plan's max_windows) counts 256-byte windows of the text: a state of one text field is
            encrypted as its bare UTF-8 text (no JSON), so max_windows x 256 bytes of text fit; any other
            state goes as its own bytes, exactly as given (PROTOCOL.md "The state plaintext")
  feedback  report a wrong answer: reads {"name"?, "question": {"type", "instructions", "criteria"?}, "answer",
            "correct", "note"?} from stdin, or [--json '<feedback>']; answer is Underseal's answer and correct the right
            one (each an option of the question). Shows exactly what will be sent and asks first; only the question
            (sealed), the two answers and the note go, never your text. e.g.
            underseal feedback --json '{"question":{"type":"noul","instructions":"Is this about billing?"},"answer":"yes","correct":"no"}'
  review    review status <id>: the status of a question sent for review (pending, approved, denied, revoked) [--json]
  verify    show the last request exactly as it went over the wire, and search it for your text
            [--search "<text>"] also look for this text in it; [--save <file>] write the raw body; [--json]
  check     check a server key file or a request body against the format checks (PROTOCOL.md "Checks"):
            underseal check <file> [plan.json] (no plan.json: the server's GET /api/plan); exit 1 names the check
            underseal check --plan [plan.json]: whether this client can use the server's plan and sends a text
            state as its bare UTF-8 bytes on it (exit 1 names why not)
            underseal check --tls: this client's TLS hello (JA3) and the group the API negotiated
  version   print the version

--timing (any command): each phase of a request on stderr, in ms since the process started; a request's marks:
          encrypt done, upload handed to OS, upload done (acknowledged; macOS and Linux), first response byte
          (server time = first byte - upload done), decrypt done.
config: UNDERSEAL_HOME (default: the user config dir), UNDERSEAL_API_URL, UNDERSEAL_CA_FILE
`

func main() {
	timing := false // --timing (any command): each phase of a request on stderr, in ms since exec
	if i := slices.Index(os.Args, "--timing"); i > 0 {
		timing, os.Args = true, slices.Delete(slices.Clone(os.Args), i, i+1)
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if os.Args[1] == "version" || os.Args[1] == "--version" {
		fmt.Println(client.VersionLine())
		return
	}
	if os.Args[1] == "check" {
		check(os.Args[2:])
		return
	}
	c, err := client.Open(client.DefaultDir(), client.Options{})
	if timing && c != nil {
		c.SetTiming(os.Stderr)
	}
	if os.Args[1] == "hook" { // a check that cannot run blocks the prompt, naming the cause
		hook(c, err)
		return
	}
	if err != nil {
		fail(err)
	}
	switch os.Args[1] {
	case "mcp":
		c.EnrollKick() // a managed computer not joined yet starts joining (background)
		// stdout is the protocol: the key upload logs its size and a line per 10% on stderr
		c.SetUploadProgress(os.Stderr, false)
		srv := mcp.New(c, os.Stdout)
		srv.Plugin = len(os.Args) > 2 && os.Args[2] == "--plugin" // the Claude Code plugin: setup, status, verify only
		if err := srv.Serve(os.Stdin); err != nil {
			fail(err)
		}
	case "status": // exit 1 when this computer cannot send a request (not set up, not signed in, a key alert)
		st := c.Status()
		if len(os.Args) > 2 && os.Args[2] == "--json" {
			b, _ := json.MarshalIndent(st, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Print(st.Text())
		}
		if !st.Ready() {
			os.Exit(1)
		}
	case "setup":
		keyFile := serverKeyFile(os.Args[2:], "setup")
		pv, err := c.SetupPreview()
		if errors.Is(err, client.ErrSetUp) { // a re-run after a failed sign-in: keep the key, resume signing in
			st := c.Status()
			if strings.HasPrefix(st.SignIn, "signed in") {
				fmt.Print("Already set up on this computer.\n\n", st.Text())
				return
			}
			fmt.Printf("This computer already has its key:\n\n%s\n%s\n\nResuming sign-in.\n", st.Image, st.Fingerprint)
			signin(c, keyFile)
			return
		}
		if err != nil {
			fail(err)
		}
		fmt.Printf("%s\n\n%s\n%s\n\nThe key will be kept in: %s\n\nAllow? [y/N] ", pv.Text, pv.Image, pv.Fingerprint, pv.Where)
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if !yes(ans) {
			c.SetupCancel(pv.Token)
			fmt.Println("Cancelled; no key was created.")
			return
		}
		d, err := c.SetupConfirm(pv.Token)
		if err != nil {
			fail(err)
		}
		fmt.Println("Created. The key is in", d.StoreWhere)
		signin(c, keyFile)
	case "signin":
		signin(c, serverKeyFile(os.Args[2:], "signin"))
	case "reset":
		fmt.Print("Delete this device's Underseal key? There is no recovery. [y/N] ")
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if !yes(ans) {
			return
		}
		if err := c.Reset(); err != nil {
			fail(err)
		}
		fmt.Println("Deleted.")
	case "decide":
		var raw string
		switch {
		case len(os.Args) == 4 && os.Args[2] == "--json":
			raw = os.Args[3]
		case len(os.Args) == 2:
			if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 { // a terminal: say what it waits for
				fmt.Fprintln(os.Stderr, "Reading the request from stdin (end with Ctrl-D; or use --json '<request>')...")
			}
			var err error
			if raw, err = readAll(); err != nil {
				fail(err)
			}
		default:
			fail(fmt.Errorf("underseal decide [--json '<request>'] (else the request on stdin): {\"model\"?, \"state\", \"questions\"}"))
		}
		if strings.TrimSpace(raw) == "" {
			fail(fmt.Errorf("no request: give it on stdin or with --json '<request>' ({\"state\", \"questions\"}; run underseal with no arguments for an example)"))
		}
		var req struct {
			Model     string                     `json:"model"`
			State     json.RawMessage            `json:"state"`
			Questions map[string]client.Question `json:"questions"`
		}
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			fail(fmt.Errorf("the request is not {\"model\"?, \"state\", \"questions\"}: %w", err))
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt) // Ctrl-C abandons the request
		defer stop()
		d, alert, err := c.Decide(ctx, req.Model, req.State, req.Questions)
		if msg, rv, ok := client.Refusal(err); ok {
			refused(ctx, c, err, msg, rv, req.Questions)
		}
		if alert != nil {
			fmt.Fprintf(os.Stderr, "KEY CHANGE ALERT: %s\n%s\n", alert.Reason, alert.Images)
		}
		if d != nil { // an answer out of range is its {"error"}; the others print, and the exit is 1
			b, _ := json.MarshalIndent(d, "", "  ")
			fmt.Println(string(b))
			if d.Usage.Cost != "" {
				fmt.Fprintln(os.Stderr, "cost $"+d.Usage.Cost)
			}
		}
		if err != nil {
			fail(err)
		}
	case "feedback":
		feedback(c, os.Args[2:])
	case "review":
		review(c, os.Args[2:])
	case "verify":
		verify(c, os.Args[2:])
	case "enroll":
		enroll(c, os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

// hook reads the UserPromptSubmit or PreToolUse (Read) input on stdin and writes the hook's JSON answer (nothing when
// clean); exit 0. Fail closed: anything that keeps the check from running blocks the prompt or the read (hooks.json
// also sets onFailure "block", so a crash or a kill blocks too).
func hook(c *client.Client, openErr error) {
	var in client.HookIn
	defer func() {
		if r := recover(); r != nil {
			out := client.HookFailed(in, fmt.Sprintf("unexpected error: %v", r), "Try again. If it keeps happening, type /underseal:status.")
			if in.Codex() {
				out = client.ForCodex(out)
			}
			json.NewEncoder(os.Stdout).Encode(out)
		}
	}()
	var out client.HookOut
	b, err := readAll()
	switch {
	case err != nil || json.Unmarshal([]byte(b), &in) != nil:
		in.Event = "" // unknown: the prompt shape (PreToolUse also honours a top-level block)
		if strings.Contains(b, `"PreToolUse"`) {
			in.Event = "PreToolUse"
		}
		out = client.HookFailed(in, "unreadable hook input", "Try again. If it keeps happening, update the Underseal plugin.")
	case openErr != nil:
		cause, fix := client.FailReason(openErr)
		out = client.HookFailed(in, cause, fix)
	default:
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		out = c.Hook(ctx, in)
	}
	if in.Codex() { // the OpenAI Codex CLI / app: the same answer in its words (client/codex.go)
		out = client.ForCodex(out)
	}
	if out != (client.HookOut{}) {
		json.NewEncoder(os.Stdout).Encode(out)
	}
}

// enroll joins this computer to its org with the managed roll out token: one line out, exit 1 on failure.
// --kick (the plugin's SessionStart hook) only starts it in the background when needed, and prints nothing.
func enroll(c *client.Client, args []string) {
	if len(args) == 1 && args[0] == "--kick" {
		c.EnrollKick()
		return
	}
	if len(args) != 0 {
		fail(fmt.Errorf("underseal enroll [--kick]"))
	}
	msg, err := c.Enroll(context.Background(), client.EnrollToken())
	if errors.Is(err, client.ErrEnrolling) {
		fmt.Println("Underseal: this computer is already joining your organization. Try again in a minute.")
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Underseal: "+err.Error())
		os.Exit(1)
	}
	fmt.Println("Underseal: " + msg)
}

// serverKeyFile reads setup's / signin's only option, --server-key-file <file> ("" without it).
func serverKeyFile(args []string, cmd string) string {
	switch {
	case len(args) == 0:
		return ""
	case len(args) == 2 && args[0] == "--server-key-file" && args[1] != "":
		return args[1]
	}
	fail(fmt.Errorf("underseal %s [--server-key-file <file>]", cmd))
	return ""
}

// signin runs the browser approval: prints the link (and opens it), waits for approve + upload. With keyFile it writes
// the server key there instead of uploading it, prints the console's upload link and the key image to match, and waits
// for the upload made in the console.
func signin(c *client.Client, keyFile string) {
	fmt.Println("Making this computer's server key and asking for approval...")
	if keyFile != "" {
		si, err := c.StartSignInServerKeyFile(keyFile)
		if err != nil {
			fail(err)
		}
		st := c.Status()
		fmt.Printf("\nWrote the server key to %s (%d MB). It computes on encrypted data and cannot decrypt it.\n"+
			"The secret key stays in %s.\n\nUpload the file in the console, with this code:\n  %s\n  code %s\n\n"+
			"Check that the page shows this picture and fingerprint:\n%s\n%s\n\nWaiting for the upload...\n",
			si.KeyFile, (si.KeyBytes+500_000)/1_000_000, st.KeyStore, si.URL, si.UserCode, st.Image, st.Fingerprint)
		if err := si.Wait(); err != nil {
			fail(err)
		}
		fmt.Println("Ready.", c.Status().SignIn)
		return
	}
	c.SetUploadProgress(os.Stdout, isTerminal(os.Stdout)) // after the approval: the size, then bytes, rate and ETA
	si, err := c.StartSignIn()
	if err != nil {
		fail(err)
	}
	fmt.Printf("\nApprove this computer in the browser:\n  %s\n  code %s\n\n", si.URL, si.UserCode)
	si.Open()
	if err := si.Wait(); err != nil {
		fail(err)
	}
	fmt.Println("Ready.", c.Status().SignIn)
}

// verify prints the last request as it went over the wire (or a demo request, not sent, before the first one).
func verify(c *client.Client, args []string) {
	var o client.VerifyOptions
	save, asJSON := "", false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--json":
			asJSON = true
		case (a == "--save" || a == "--search") && i+1 < len(args):
			if i++; a == "--save" {
				save = args[i]
			} else {
				o.Search = args[i]
			}
		default:
			fail(fmt.Errorf("underseal verify [--search \"<text>\"] [--save <file>] [--json]"))
		}
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	v, err := c.Verify(ctx, o)
	if err != nil {
		fail(err)
	}
	if save != "" {
		if err := os.WriteFile(save, v.Body, 0o600); err != nil {
			fail(err)
		}
	}
	if asJSON {
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Print(v.Text())
	}
	if save != "" {
		fmt.Fprintf(os.Stderr, "Saved the raw body (%d bytes) to %s\n", len(v.Body), save)
	}
}

// refused prints a safety refusal and exits 1. When the server offers a review and a person is at a terminal, it asks
// "Send this question to Underseal for review?" and, only on yes, sends the refused question (exactly as given, never
// the state) with an optional note. No terminal (a script, a pipe): it says so and sends nothing.
func refused(ctx context.Context, c *client.Client, err error, msg string, rv *client.Review, qs map[string]client.Question) {
	fmt.Fprintln(os.Stderr, "underseal:", err)
	q, has := client.Question{}, false
	if rv != nil {
		q, has = qs[rv.Question]
	}
	if !has {
		os.Exit(1)
	}
	tty, ok := terminal()
	if !ok {
		fmt.Fprintf(os.Stderr, "\n%s\nNot sent: run underseal decide in a terminal to be asked.\n", client.RefusalText(msg, rv))
		os.Exit(1)
	}
	defer tty.Close()
	in := bufio.NewReader(tty)
	fmt.Fprintf(os.Stderr, "\n%s [y/N] ", client.RefusalText(msg, rv))
	if a, _ := in.ReadString('\n'); !yes(a) {
		fmt.Fprintln(os.Stderr, "Not sent.")
		os.Exit(1)
	}
	fmt.Fprint(os.Stderr, "Note for the reviewer (optional, Enter to skip): ")
	note, _ := in.ReadString('\n')
	st, err := c.SendReview(ctx, rv, q, strings.TrimSpace(note))
	if err != nil {
		fail(err)
	}
	fmt.Fprintf(os.Stderr, "Sent for review: %s (%s). Check it with: underseal review status %s\n", st.ID, st.Status, st.ID)
	os.Exit(1) // the request itself stays refused until the review is approved
}

// isTerminal: f is a terminal (a console on Windows), not a pipe or a file.
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// terminal: the person's terminal to ask on, when stderr is one (never in a script or a pipe).
func terminal() (*os.File, bool) {
	if fi, err := os.Stderr.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return nil, false
	}
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	f, err := os.Open(name)
	return f, err == nil
}

// yes: the answer is y or yes. A piped answer may come with a byte-order mark, as UTF-16, or with CRLF (Windows
// PowerShell 5.1 pipes "y" to a native program in its $OutputEncoding, which can add a BOM), so those are dropped.
func yes(a string) bool {
	a = strings.NewReplacer("\xef\xbb\xbf", "", "\xff\xfe", "", "\xfe\xff", "", "\x00", "").Replace(a)
	a = strings.ToLower(strings.TrimSpace(a))
	return a == "y" || a == "yes"
}

// feedback is `underseal feedback [--json '<feedback>']` (else the feedback on stdin): it shows exactly what will be
// sent, says it reaches Underseal in a form the team can read, and sends (with consent) only on y. The answer is read from the terminal; with --json and no terminal (a script), from stdin.
func feedback(c *client.Client, args []string) {
	var raw string
	asked := os.Stdin
	switch {
	case len(args) == 2 && args[0] == "--json":
		raw = args[1]
	case len(args) == 0:
		var err error
		if raw, err = readAll(); err != nil {
			fail(err)
		}
		asked = nil // stdin was the feedback
	default:
		fail(fmt.Errorf("underseal feedback [--json '<feedback>'] (else the feedback on stdin): {\"name\"?, \"question\", \"answer\", \"correct\", \"note\"?}"))
	}
	var f client.Feedback
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		fail(fmt.Errorf("the feedback is not {\"name\"?, \"question\", \"answer\", \"correct\", \"note\"?}: %w", err))
	}
	text, err := client.FeedbackText(f)
	if err != nil {
		fail(err)
	}
	if tty, ok := terminal(); ok {
		defer tty.Close()
		asked = tty
	}
	if asked == nil {
		fmt.Fprintf(os.Stderr, "%s\nNot sent: run underseal feedback in a terminal (or with --json) to be asked.\n", text)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "%s\n\nSend? [y/N] ", text)
	if a, _ := bufio.NewReader(asked).ReadString('\n'); !yes(a) {
		fmt.Fprintln(os.Stderr, "Not sent.")
		return
	}
	f.Consent = true // the user said y to the text above, which ends with client.FeedbackConsentNote
	if _, err := c.SendFeedback(context.Background(), f); err != nil {
		fail(err)
	}
	fmt.Println(client.FeedbackThanks)
}

// review is `underseal review status <id> [--json]`.
func review(c *client.Client, args []string) {
	if len(args) < 2 || len(args) > 3 || args[0] != "status" || (len(args) == 3 && args[2] != "--json") {
		fail(fmt.Errorf("underseal review status <id> [--json]"))
	}
	st, err := c.ReviewStatus(context.Background(), args[1])
	if err != nil {
		fail(err)
	}
	if len(args) == 3 {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("Review %s: %s", st.ID, st.Status)
	if st.Reason != "" {
		fmt.Printf(" (%s)", st.Reason)
	}
	fmt.Println()
}

func readAll() (string, error) {
	var b strings.Builder
	r := bufio.NewReader(os.Stdin)
	_, err := r.WriteTo(&b)
	return b.String(), err
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "underseal:", err)
	os.Exit(1)
}

// check is `underseal check <file> [plan.json]`: the format checks on a server key file or a POST /api/decisions body
// (PROTOCOL.md "Checks"). Exit 0 passed, 1 a check failed (its code and message), 2 usage or a plan this client
// does not know (update it). `underseal check --tls`: this client's TLS hello (checkTLS).
func check(args []string) {
	if len(args) == 1 && args[0] == "--tls" {
		checkTLS()
		return
	}
	if len(args) >= 1 && len(args) <= 2 && args[0] == "--plan" {
		checkPlan(args[1:])
		return
	}
	if len(args) < 1 || len(args) > 2 {
		fmt.Fprintln(os.Stderr, "usage: underseal check <server-key or request file> [plan.json] (no plan.json: GET /api/plan) | --plan [plan.json] | --tls")
		os.Exit(2)
	}
	buf, err := os.ReadFile(args[0])
	if err != nil {
		fail(err)
	}
	var plan []byte
	if len(args) == 2 {
		plan, err = os.ReadFile(args[1])
	} else {
		c, oerr := client.Open(client.DefaultDir(), client.Options{})
		if oerr != nil {
			fail(oerr)
		}
		plan, err = c.PlanJSON(context.Background())
	}
	if err != nil {
		fail(err)
	}
	var pl ckks.CheckPlan
	if err := json.Unmarshal(plan, &pl); err != nil {
		fail(fmt.Errorf("plan: %w", err))
	}
	what, note := "request", ""
	if ckks.IsServerKey(buf) {
		what, err = "server key", ckks.CheckKey(buf, &pl)
	} else {
		note, err = ckks.CheckRequest(buf, &pl)
	}
	var stale *ckks.ErrStale
	switch {
	case errors.As(err, &stale):
		fmt.Fprintln(os.Stderr, "underseal check:", err)
		os.Exit(2)
	case err != nil:
		fmt.Println(err)
		os.Exit(1)
	}
	if note != "" {
		note = "; " + note
	}
	fmt.Printf("ok: %s, %d bytes%s\n", what, len(buf), note)
}

// checkPlan is `underseal check --plan [plan.json]` (no file: the API's GET /api/plan): exit 0 when this client can use
// the plan (client.AcceptPlan: preset, layout and input in supported.json), 1 naming what it cannot. Then plaintext
// parity (client.PlaintextParity): a text state reaches the server as exactly its UTF-8 bytes on this plan.
func checkPlan(args []string) {
	var b []byte
	var err error
	if len(args) == 1 {
		b, err = os.ReadFile(args[0])
	} else {
		c, oerr := client.Open(client.DefaultDir(), client.Options{})
		if oerr != nil {
			fail(oerr)
		}
		b, err = c.PlanJSON(context.Background())
	}
	if err != nil {
		fail(err)
	}
	p, err := client.AcceptPlan(b)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	// the same client, end to end on this plan: a text state is encrypted as its bare UTF-8 bytes (no wrapper), read
	// back from the payload's wire bytes as the server sees them
	w, err := client.PlaintextParity(p, client.ParityText)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Printf("ok: plan preset %s layout %s; plaintext parity: a text state reaches the server as its bare UTF-8 bytes (%d windows) (client %s)\n", p.Preset, p.Layout, w, client.VersionLine())
}

// checkTLS is `underseal check --tls` (PROTOCOL.md section 1): prints this client's TLS hello (JA3 string
// and MD5), whether it offers only the post-quantum hybrids (pqc.Groups), and the group the API negotiated
// on GET /api/plan. Exit 0 when the API answered 200 over one of pqc.Groups, 1 otherwise (the client refuses any other
// group, so a server or proxy without them shows as a handshake error).
func checkTLS() {
	b, err := pqc.Hello()
	if err != nil {
		fail(err)
	}
	s, err := pqc.JA3(b)
	if err != nil {
		fail(err)
	}
	only := "yes"
	if !pqc.PQOnly(s) {
		only = "no"
	}
	fmt.Printf("ja3 %s\nhello %s\noffers only %s: %s\n", pqc.JA3Hash(s), s, pqc.GroupNames, only)
	c, err := client.Open(client.DefaultDir(), client.Options{})
	if err != nil {
		fail(err)
	}
	api, group, st, err := c.TLSCheck(context.Background())
	switch {
	case err != nil:
		fmt.Printf("group unknown (%s: %v)\n", api, err)
		os.Exit(1)
	case st != 200 || !pqc.AllowedName(group):
		fmt.Printf("group %s (%s answered %d)\n", group, api, st)
		os.Exit(1)
	}
	fmt.Printf("group %s (%s answered 200)\n", group, api)
}
