package client

// Managed roll out. An admin's device manager writes Claude Code's managed settings: the plugin forced on and the org's
// enrollment token in env (UNDERSEAL_ENROLL_TOKEN). On a computer that is not set up, the client then joins the org by
// itself: it makes the secret key here (keychain, no prompt), uploads only the server key, and calls POST /api/enroll;
// no browser. Until it has joined, the prompt hook blocks with one line saying why.
//
// The managed file never turns anything on locally but the joining: the org's "allow send anyway" setting comes only
// from the server (POST /api/keys/{id}/ready, the score header), never from a file on the computer.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"underseal.dev/client/internal/devkey"
)

// EnrollEnv is the managed-settings env name that carries the org's enrollment token.
const EnrollEnv = "UNDERSEAL_ENROLL_TOKEN"

// EnrollRetry: after a failed join, how long before the hook or a new session tries again. A variable for tests.
var EnrollRetry = time.Minute

// enrollStale: a join lock older than this is left over from a killed process (a join takes seconds to a minute).
const enrollStale = 10 * time.Minute

var enrollTok = regexp.MustCompile(`^ue1_[0-9A-Za-z]{12}_[0-9A-Za-z]{32}$`)

// managedDir is Claude Code's managed settings folder on this OS (code.claude.com/docs/en/managed-settings). A
// variable so tests can point it at a temp dir.
var managedDir = func() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ClaudeCode"
	case "windows":
		pf := os.Getenv("ProgramW6432")
		if pf == "" {
			pf = os.Getenv("ProgramFiles")
		}
		return filepath.Join(pf, "ClaudeCode")
	}
	return "/etc/claude-code"
}

// EnrollToken is the org's enrollment token: the env (Claude Code passes managed env to the plugin), else the managed
// settings files themselves (the Desktop extension is not started with that env): managed-settings.json, then the
// managed-settings.d drop-ins in name order, the last one setting it wins (Claude Code's merge order). "" when none.
func EnrollToken() string {
	if v := strings.TrimSpace(os.Getenv(EnrollEnv)); v != "" && !strings.HasPrefix(v, "${") {
		return v
	}
	d := managedDir()
	files := []string{filepath.Join(d, "managed-settings.json")}
	if ents, err := os.ReadDir(filepath.Join(d, "managed-settings.d")); err == nil {
		for _, e := range ents { // ReadDir sorts by name
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
				files = append(files, filepath.Join(d, "managed-settings.d", e.Name()))
			}
		}
	}
	tok := ""
	for _, f := range files {
		var s struct {
			Env map[string]string `json:"env"`
		}
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &s) == nil {
			if v := strings.TrimSpace(s.Env[EnrollEnv]); v != "" {
				tok = v
			}
		}
	}
	return tok
}

// EnrollState is enroll.json in the config dir: the last join attempt (what the hook and status show).
type EnrollState struct {
	OK  bool      `json:"ok"`
	Msg string    `json:"msg"` // one line for the person
	At  time.Time `json:"at"`
}

// ErrEnrolling: the join is running (another process holds the lock).
var ErrEnrolling = errors.New("this computer is joining your organization")

// errEnroll is a join that failed, with the one line the person reads.
type errEnroll struct {
	msg   string
	retry bool // tried again by itself (EnrollRetry); otherwise it needs the admin
}

func (e *errEnroll) Error() string { return e.msg }

func (c *Client) enrollPath() string { return filepath.Join(c.Dir, "enroll.json") }
func (c *Client) enrollLock() string { return filepath.Join(c.Dir, "enroll.lock") }

// LastEnroll is the last join attempt (nil: none).
func (c *Client) LastEnroll() *EnrollState {
	var e EnrollState
	b, err := os.ReadFile(c.enrollPath())
	if err != nil || json.Unmarshal(b, &e) != nil {
		return nil
	}
	return &e
}

// joined: this computer has an active key on this API URL (read from disk; no lock).
func (c *Client) joined() bool {
	st, err := readState(c.Dir)
	if err != nil || st.Key == nil || st.Key.RegisteredAt.IsZero() || st.Key.Server != c.cfg.APIURL {
		return false
	}
	cred, _ := c.ks.Credential()
	return cred != ""
}

// Enroll joins this computer to the org that tok belongs to. -> the one line to show. Already set up: nothing is
// done. A join already running in another process: ErrEnrolling. The result is kept in enroll.json.
func (c *Client) Enroll(ctx context.Context, tok string) (_ string, err error) {
	defer setupBusy(&err)
	if c.joined() {
		return "Underseal is already set up on this computer.", nil
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", &errEnroll{msg: "No roll out token on this computer. Ask your admin, or type /underseal:setup to set it up yourself."}
	}
	if !enrollTok.MatchString(tok) {
		return c.enrollDone(&errEnroll{msg: "The roll out token on this computer isn't valid. Ask your admin to push the script from the Roll out page again."})
	}
	os.MkdirAll(c.Dir, 0o700)
	os.WriteFile(filepath.Join(c.Dir, "enroll.token"), []byte(tokenID(tok)), 0o600)
	f, err := os.OpenFile(c.enrollLock(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		if fi, serr := os.Stat(c.enrollLock()); serr == nil && time.Since(fi.ModTime()) > enrollStale {
			os.Remove(c.enrollLock())
			f, err = os.OpenFile(c.enrollLock(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		}
	}
	if errors.Is(err, fs.ErrExist) {
		return "", ErrEnrolling
	}
	if err != nil {
		return "", err
	}
	fmt.Fprint(f, os.Getpid())
	f.Close()
	defer os.Remove(c.enrollLock())
	if c.joined() { // joined while we took the lock
		return "Underseal is already set up on this computer.", nil
	}
	return c.enrollDone(c.enroll(ctx, tok))
}

// enrollDone records the outcome in enroll.json -> the line and the error.
func (c *Client) enrollDone(err error) (string, error) {
	e := EnrollState{OK: err == nil, At: time.Now().UTC().Truncate(time.Second),
		Msg: "This computer joined your organization. Underseal is on."}
	if err != nil {
		e.Msg = enrollLine(err)
	}
	writeJSON(c.enrollPath(), e)
	if err != nil {
		return "", &errEnroll{msg: e.Msg, retry: enrollRetries(err)}
	}
	return e.Msg, nil
}

// enrollLine: the one line a failed join shows.
func enrollLine(err error) string {
	var ee *errEnroll
	var ae *apiErr
	switch {
	case errors.As(err, &ee):
		return ee.msg
	case errors.As(err, &ae) && ae.Code == 401 && strings.HasPrefix(ae.Msg, "enroll_replaced"):
		return "Your organization made a new roll out token. Ask your admin to push the current script from the Roll out page."
	case errors.As(err, &ae) && ae.Code == 401 && strings.HasPrefix(ae.Msg, "enroll_off"):
		return "Your organization turned roll out off. Ask your admin, or type /underseal:setup to set it up yourself."
	case errors.As(err, &ae) && ae.Code == 401:
		return "The roll out token on this computer isn't valid. Ask your admin to push the script from the Roll out page again."
	case errors.As(err, &ae) && ae.Code == 409 && strings.HasPrefix(ae.Msg, "enroll_full"):
		return "Your organization has reached its limit of computers. Ask your admin."
	case errors.As(err, &ae) && ae.Code == 429:
		return "Many computers are joining right now. Underseal will try again in a few minutes."
	}
	cause, fix := FailReason(err)
	return "Couldn't join your organization (" + cause + "). " + fix
}

// enrollRetries: whether a failed join is tried again by itself (a token problem waits for the admin's new file, so
// it is tried again only when the token changes).
func enrollRetries(err error) bool {
	var ee *errEnroll
	var ae *apiErr
	switch {
	case errors.As(err, &ee):
		return false
	case errors.As(err, &ae) && (ae.Code == 401 || ae.Code == 409 || ae.Code == 400):
		return false
	}
	return true
}

func (c *Client) enroll(ctx context.Context, tok string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	if c.st.Device == nil { // the key is made here, without a prompt: the org's admin chose this computer
		master := make([]byte, 32)
		if c.opt.Master != nil {
			copy(master, c.opt.Master)
		} else if _, err := rand.Read(master); err != nil {
			return err
		}
		defer clear(master)
		sk, fp, err := deviceKey(master)
		if err != nil {
			return err
		}
		keyID := sk.KeyID
		sk.Wipe()
		if err := c.ks.Set(master); err != nil {
			return fmt.Errorf("storing the key in %s: %w", c.ks.Where(), err)
		}
		c.st.Device = &Device{fp.Text, DevicePreset, keyID, time.Now().UTC().Truncate(time.Second), c.ks.Kind(), c.ks.Where()}
		c.st.Key = nil
		if err := c.save(fDevice, fKey); err != nil {
			return err
		}
	} else if r := c.st.Key; r != nil && r.Server == c.cfg.APIURL { // an earlier sign-in that never finished: drop it
		if cred, _ := c.ks.Credential(); cred != "" {
			c.call(ctx, SmallTimeout, "DELETE", "/api/keys/"+r.ID, nil, nil, cred)
		}
		c.st.Key = nil
		c.save(fKey)
	}
	sk, fp, alert, err := c.loadKey()
	if err != nil {
		if alert != nil {
			return &errEnroll{msg: "This computer's Underseal key changed. Type /underseal:status, and don't continue until you know why."}
		}
		return err
	}
	defer sk.Wipe()
	p, _, err := c.fetchServer(ctx) // caches the plan and question key for requests
	if err != nil {
		return err
	}
	key, err := serverKey(sk, &devkey.Plan{Preset: p.Preset, KeySet: p.KeySet, RotLevels: p.RotLevels, RelinTop: p.RelinTop, Order: p.Order})
	if err != nil {
		return err
	}
	osUser := ""
	if u, err := user.Current(); err == nil {
		osUser = u.Username
	}
	var d struct {
		Credential string    `json:"credential"`
		KeyID      string    `json:"keyId"`
		UploadURL  string    `json:"uploadUrl"`
		Multipart  *keyParts `json:"multipart"`
	}
	if err := c.postJSON("/api/enroll", map[string]any{"token": tok, "hostname": c.cfg.DeviceName, "osUser": osUser,
		"fp": fp.Text, "keySet": p.KeySet, "bytes": len(key), "crc32c": devkey.CRC32C(key)}, &d, ""); err != nil {
		return err
	}
	if d.Credential == "" || d.KeyID == "" || d.UploadURL == "" {
		return errors.New("the server's answer to the join is incomplete")
	}
	if err := c.ks.SetCredential(d.Credential); err != nil {
		return fmt.Errorf("storing the credential in %s: %w", c.ks.Where(), err)
	}
	c.st.Key = &Registration{ID: d.KeyID, Fingerprint: fp.Text, Server: c.cfg.APIURL, KeySet: p.KeySet, Bytes: len(key)}
	defer c.save(fKey, fPins, fTLS, fOrg)
	if err := c.putKey(ctx, d.UploadURL, d.Multipart, key); err != nil {
		return fmt.Errorf("uploading the server key: %w", err)
	}
	var rd keyReady
	if err := c.postJSON("/api/keys/"+d.KeyID+"/ready", map[string]any{}, &rd, d.Credential); err != nil {
		return fmt.Errorf("activating the key: %w", err)
	}
	if rd.AllowSendAnyway != nil {
		c.seeOrg(*rd.AllowSendAnyway)
	}
	c.st.Key.RegisteredAt = time.Now().UTC().Truncate(time.Second)
	return nil
}

// enrollWait: the hook's view of roll out on a computer that is not set up. -> nil when there is no roll out token
// (the usual "not set up" applies), else the error the hook blocks with; it starts a join in the background when none
// is running and the last one may be retried (failed for a passing reason more than EnrollRetry ago, or with another
// token).
func (c *Client) enrollWait() error {
	tok := EnrollToken()
	if tok == "" || c.joined() {
		return nil
	}
	if fi, err := os.Stat(c.enrollLock()); err == nil && time.Since(fi.ModTime()) <= enrollStale {
		return ErrEnrolling
	}
	last, tried := c.LastEnroll(), c.enrollTried()
	if last != nil && !last.OK && tried == tokenID(tok) {
		var ee errEnroll
		ee.msg, ee.retry = last.Msg, !strings.Contains(last.Msg, "Ask your admin")
		if !ee.retry || time.Since(last.At) < EnrollRetry {
			return &ee
		}
	}
	if err := SpawnEnroll(); err != nil {
		return &errEnroll{msg: "Couldn't start joining your organization: " + clip(oneLine(err), 120)}
	}
	return ErrEnrolling
}

// enrollTried: the id part of the token the last join used ("" unknown). The secret is not written down.
func (c *Client) enrollTried() string {
	b, _ := os.ReadFile(filepath.Join(c.Dir, "enroll.token"))
	return string(b)
}

func tokenID(tok string) string {
	if len(tok) >= 16 {
		return tok[:16]
	}
	return tok
}

// SpawnEnroll starts `underseal enroll` detached (it outlives the hook or the MCP server that started it; nothing of it
// is waited for). A variable so tests run the join in-process instead.
var SpawnEnroll = func() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "enroll")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// EnrollKick is the session start's (SessionStart hook, MCP server start) step: on a computer with a roll out token
// and no key yet, start the join in the background. Quiet; never blocks.
func (c *Client) EnrollKick() { c.enrollWait() }

// enrollStatus is the roll out line `underseal status` shows ("" when no join was tried).
func (c *Client) enrollStatus() string {
	e := c.LastEnroll()
	if e == nil {
		return ""
	}
	return e.Msg + " (" + e.At.Local().Format("Jan 2 15:04") + ")"
}
