package client

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeClock: a clock the test moves by hand.
type fakeClock struct{ t time.Time }

func (f *fakeClock) now() time.Time { return f.t }

func TestProgressLine(t *testing.T) {
	for _, c := range []struct {
		sent, total int64
		el          time.Duration
		want        string
	}{
		{0, 235_165_573, 0, "0.0 / 235.2 MB  0%  -- MB/s  ETA --"},
		{84_200_000, 235_165_573, 10 * time.Second, "84.2 / 235.2 MB  35%  8.4 MB/s  ETA 18s"},
		{10_000_000, 235_165_573, 10 * time.Second, "10.0 / 235.2 MB  4%  1.0 MB/s  ETA 3m45s"},
		{1_000_000, 235_165_573, 10 * time.Second, "1.0 / 235.2 MB  0%  0.1 MB/s  ETA 39m02s"},
		{235_165_573, 235_165_573, 47 * time.Second, "235.2 / 235.2 MB  100%  5.0 MB/s  done"},
	} {
		if got := progressLine(c.sent, c.total, c.el); got != c.want {
			t.Errorf("progressLine(%d, %d, %v) = %q, want %q", c.sent, c.total, c.el, got, c.want)
		}
	}
	for d, want := range map[time.Duration]string{0: "0s", 45 * time.Second: "45s", 185 * time.Second: "3m05s",
		3720 * time.Second: "1h02m"} {
		if got := fmtETA(d); got != want {
			t.Errorf("fmtETA(%v) = %q, want %q", d, got, want)
		}
	}
	if got := UploadAnnounce(235_165_573); got != "Uploading your server key (235 MB). This happens once per computer." {
		t.Errorf("announce %q", got)
	}
	if got := fmtMB(400_000); got != "0.4 MB" {
		t.Errorf("fmtMB small %q", got)
	}
}

// TestProgressLines: off a terminal (a pipe, a log, the MCP plugin's stderr), one plain line at each 10% and nothing
// else: no carriage returns, no escapes, a newline after each, the last one 100%. A big jump prints its last step only.
func TestProgressLines(t *testing.T) {
	clk := &fakeClock{time.Unix(0, 0)}
	var buf bytes.Buffer
	const total = 1_000_000
	p := newProgress(&buf, false, total, clk.now)
	for sent := 0; sent < total; sent += 32 << 10 {
		clk.t = clk.t.Add(10 * time.Millisecond)
		p.add(min(32<<10, total-sent))
	}
	p.finish()
	out := buf.String()
	if strings.ContainsAny(out, "\r\x1b") {
		t.Fatalf("pipe output has \\r or an escape: %q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 10 {
		t.Fatalf("%d lines, want 10:\n%s", len(lines), out)
	}
	for i, l := range lines {
		pct, err := strconv.Atoi(l[strings.Index(l, "MB  ")+4 : strings.Index(l, "%")])
		if want := (i + 1) * 10; err != nil || pct < want || pct >= want+10 {
			t.Fatalf("line %d %q: want %d%% to %d%%", i, l, want, want+9)
		}
	}
	if !strings.Contains(lines[9], "100%") || !strings.HasSuffix(lines[9], "done") {
		t.Fatalf("last line %q", lines[9])
	}

	buf.Reset()
	p = newProgress(&buf, false, total, clk.now)
	p.add(total / 2)
	p.add(total / 2)
	if got := strings.Count(buf.String(), "\n"); got != 2 {
		t.Fatalf("jumps 0 -> 50 -> 100%%: %d lines, want 2:\n%s", got, buf.String())
	}
	buf.Reset()
	p.reset() // a transport retry starts the count again
	p.add(total)
	if !strings.Contains(buf.String(), "100%") || strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("after reset: %q", buf.String())
	}
}

// TestProgressTerminal: on a terminal, one line rewritten in place with \r only (no ANSI escapes: PowerShell 5.1's
// console shows them raw), padded over a longer earlier line, at most every ttyEvery, ending with a newline.
func TestProgressTerminal(t *testing.T) {
	clk := &fakeClock{time.Unix(0, 0)}
	var buf bytes.Buffer
	const total = 235_165_573
	p := newProgress(&buf, true, total, clk.now)
	for i := 0; i < 100; i++ { // 100 chunks over 10 s: a redraw every 200 ms at most
		clk.t = clk.t.Add(100 * time.Millisecond)
		p.add(total / 100)
	}
	p.add(total - total/100*100)
	p.finish()
	p.finish() // idempotent
	out := buf.String()
	if strings.Contains(out, "\x1b") {
		t.Fatalf("terminal output has an ANSI escape: %q", out)
	}
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("want exactly one final newline: %q", out)
	}
	draws := strings.Split(strings.TrimSuffix(out, "\n"), "\r")[1:]
	if len(draws) < 40 || len(draws) > 60 {
		t.Fatalf("%d redraws for 10 s at 200 ms, want ~50", len(draws))
	}
	last := draws[len(draws)-1]
	if !strings.Contains(last, "235.2 / 235.2 MB  100%") || !strings.Contains(last, "done") {
		t.Fatalf("last draw %q", last)
	}
	// a shorter line blanks the rest of the longer one before it
	buf.Reset()
	p = newProgress(&buf, true, total, clk.now)
	clk.t = clk.t.Add(time.Second)
	p.add(1_000_000) // "... ETA 3m54s" (long)
	clk.t = clk.t.Add(time.Hour)
	p.add(total - 1_000_000) // "... done" (shorter)
	draws = strings.Split(buf.String(), "\r")[1:]
	if len(draws) != 2 || len(draws[1]) < len(draws[0]) {
		t.Fatalf("draws %q: the second must cover the first", draws)
	}
}

// TestSignInUploadProgress: setup's server key upload says its size first, then reports progress, and the PUT is the
// same as without it: the same bytes with a Content-Length (never chunked). The secret key never shows up in it.
func TestSignInUploadProgress(t *testing.T) {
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
	var buf bytes.Buffer
	c.SetUploadProgress(&buf, false)
	si, err := c.StartSignIn()
	if err != nil || si.Wait() != nil {
		t.Fatal("sign-in", err)
	}
	if s.puts != 1 || len(s.serverKey) != si.KeyBytes || s.putLen != int64(si.KeyBytes) || s.putChunked {
		t.Fatalf("PUT: %d puts, %d bytes, Content-Length %d, chunked %v; key %d bytes", s.puts, len(s.serverKey), s.putLen, s.putChunked, si.KeyBytes)
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if lines[0] != UploadAnnounce(int64(si.KeyBytes)) {
		t.Fatalf("first line %q", lines[0])
	}
	if len(lines) < 2 || !strings.Contains(lines[len(lines)-1], "100%") {
		t.Fatalf("progress lines:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), stubCred) {
		t.Fatal("the credential was printed")
	}
	t.Logf("\n%s", buf.String())
}
