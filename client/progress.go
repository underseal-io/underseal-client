package client

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// Upload progress for the server key (hundreds of MB, once per computer): without it setup looks hung after the
// browser approval. Plain ASCII and no terminal escapes, so it reads the same on macOS, Linux and Windows consoles
// (PowerShell 5.1's console has no ANSI by default): on a terminal one line is rewritten in place with \r and padded
// with spaces over the last one; anywhere else (a pipe, a log, the MCP plugin's stderr) a line at each 10%.

// SetUploadProgress makes the server key uploads (setup's, and the re-upload after a key_missing) report to w:
// one line before the upload ("Uploading your server key (N MB). This happens once per computer."), then progress.
// tty: w is a terminal (update in place); else a line every 10%. nil w: silent (the default).
func (c *Client) SetUploadProgress(w io.Writer, tty bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.progW, c.progTTY = w, tty
}

// UploadAnnounce is the line printed before the upload starts.
func UploadAnnounce(n int64) string {
	return fmt.Sprintf("Uploading your server key (%s). This happens once per computer.", fmtMB(n))
}

// progress reports bytes sent of total to w (see SetUploadProgress). Safe for one writer goroutine at a time.
type progress struct {
	w        io.Writer
	tty      bool
	total    int64
	start    time.Time
	now      func() time.Time
	mu       sync.Mutex
	sent     int64
	last     time.Time // last terminal redraw
	lastLen  int       // length of the last terminal line, to blank it over
	nextTick int64     // non-terminal: the next 10% step to print (1..10)
	done     bool
}

// ttyEvery: the least time between two in-place redraws on a terminal.
const ttyEvery = 200 * time.Millisecond

func newProgress(w io.Writer, tty bool, total int64, now func() time.Time) *progress {
	if now == nil {
		now = time.Now
	}
	return &progress{w: w, tty: tty, total: total, start: now(), now: now, nextTick: 1}
}

// add records n more bytes sent and prints if due.
func (p *progress) add(n int) {
	if p == nil || n <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sent = min(p.sent+int64(n), p.total)
	t := p.now()
	if p.tty {
		if p.sent == p.total || t.Sub(p.last) >= ttyEvery {
			p.redraw(t)
		}
		return
	}
	for p.total > 0 && p.nextTick <= 10 && p.sent*10 >= p.nextTick*p.total {
		p.nextTick++
		for p.nextTick <= 10 && p.sent*10 >= p.nextTick*p.total { // a big jump prints its last step only
			p.nextTick++
		}
		fmt.Fprintln(p.w, progressLine(p.sent, p.total, t.Sub(p.start)))
	}
}

// reset is a fresh attempt of the same upload (a retry): the count starts again.
func (p *progress) reset() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sent, p.start, p.nextTick = 0, p.now(), 1
}

// finish ends the terminal line (so what follows starts on its own line). Idempotent.
func (p *progress) finish() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done {
		return
	}
	p.done = true
	if p.tty {
		p.redraw(p.now())
		fmt.Fprintln(p.w)
	}
}

func (p *progress) redraw(t time.Time) {
	p.last = t
	s := "  " + progressLine(p.sent, p.total, t.Sub(p.start))
	pad := ""
	if len(s) < p.lastLen {
		pad = strings.Repeat(" ", p.lastLen-len(s))
	}
	p.lastLen = len(s)
	fmt.Fprint(p.w, "\r"+s+pad)
}

// progressLine: "84.2 / 235.2 MB  35%  8.4 MB/s  ETA 18s" (rate and ETA "--" for the first half second).
func progressLine(sent, total int64, elapsed time.Duration) string {
	pct := int64(100)
	if total > 0 {
		pct = sent * 100 / total
	}
	rate, eta := "-- MB/s", "ETA --"
	if sent >= total && total > 0 {
		eta = "done"
	}
	if sent > 0 && (elapsed >= 500*time.Millisecond || sent >= total && elapsed > 0) { // a rate once it means something
		bps := float64(sent) / elapsed.Seconds()
		rate = fmt.Sprintf("%.1f MB/s", bps/1e6)
		if sent < total {
			eta = "ETA " + fmtETA(time.Duration(float64(total-sent)/bps*float64(time.Second)))
		}
	}
	return fmt.Sprintf("%.1f / %.1f MB  %d%%  %s  %s", float64(sent)/1e6, float64(total)/1e6, pct, rate, eta)
}

// fmtMB: n bytes as whole decimal megabytes ("235 MB"); under 1 MB, one decimal.
func fmtMB(n int64) string {
	if n < 1_000_000 {
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	}
	return fmt.Sprintf("%d MB", (n+500_000)/1_000_000)
}

// fmtETA: "45s", "3m05s", "1h02m".
func fmtETA(d time.Duration) string {
	s := int64(d.Round(time.Second) / time.Second)
	switch {
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		return fmt.Sprintf("%dm%02ds", s/60, s%60)
	}
	return fmt.Sprintf("%dh%02dm", s/3600, s%3600/60)
}

// progressReader counts what the HTTP transport reads of the body into p.
type progressReader struct {
	r io.Reader
	p *progress
}

func (r *progressReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	r.p.add(n)
	return n, err
}
