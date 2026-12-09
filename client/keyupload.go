package client

// The server key upload. Every API call carries UploadHeader, so an answer that hands
// out an upload link also carries "multipart" when the server supports it: presigned part PUTs of PartBytes each
// (content-length signed) and a presigned CompleteMultipartUpload. putKey PUTs the parts UploadConc at a time,
// retries a failed part on its own (not the whole key), then posts the part list. A multipart failure falls back to
// the single PUT (uploadUrl), which every server answer still carries.

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"underseal.dev/client/internal/pqc"
)

// UploadHeader / UploadMultipart: the request header that asks for the multipart form of an upload link.
const (
	UploadHeader    = "X-Underseal-Upload"
	UploadMultipart = "multipart"
)

// UploadConc: parts in flight at once.
const UploadConc = 8

// PartRetries: extra attempts of one part after a failure.
const PartRetries = 2

// keyParts is the server's "multipart" answer.
type keyParts struct {
	UploadID  string   `json:"uploadId"`
	PartBytes int64    `json:"partBytes"`
	Parts     []string `json:"parts"`
	Complete  string   `json:"completeUrl"`
}

// ok: the parts cover exactly n bytes (every part PartBytes but the last, which is 1..PartBytes).
func (p *keyParts) ok(n int) bool {
	if p == nil || p.PartBytes <= 0 || len(p.Parts) == 0 || p.Complete == "" {
		return false
	}
	k := int64(len(p.Parts))
	return (k-1)*p.PartBytes < int64(n) && int64(n) <= k*p.PartBytes
}

type completeUpload struct {
	XMLName xml.Name       `xml:"CompleteMultipartUpload"`
	Parts   []completePart `xml:"Part"`
}

type completePart struct {
	PartNumber int    `xml:"PartNumber"`
	ETag       string `xml:"ETag"`
}

// putKey uploads the server key (c.mu held): the parts when mp is usable, else (or when they fail) the single PUT to
// single, reporting progress where SetUploadProgress says (a fallback starts the count again).
func (c *Client) putKey(ctx context.Context, single string, mp *keyParts, key []byte) error {
	var prog *progress
	if c.progW != nil {
		fmt.Fprintln(c.progW, UploadAnnounce(int64(len(key))))
		prog = newProgress(c.progW, c.progTTY, int64(len(key)), nil)
	}
	defer prog.finish()
	if mp.ok(len(key)) {
		err := c.putParts(ctx, mp, key, prog)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		prog.reset()
	}
	return c.putSingle(ctx, single, key, prog)
}

// rawCall is one request to a presigned upload URL under the PQ policy, without touching the client's state (safe
// from many goroutines) -> status, ETag, body.
func (c *Client) rawCall(ctx context.Context, timeout time.Duration, method, u string, body []byte, ctype string) (int, string, []byte, error) {
	if err := pqc.CheckURL(u); err != nil {
		return 0, "", nil, err
	}
	hc, err := c.httpClient()
	if err != nil {
		return 0, "", nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return 0, "", nil, err
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "underseal-client/"+Version)
	resp, err := hc.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, resp.Header.Get("ETag"), b, err
}

// putParts PUTs every part (UploadConc in flight, each retried PartRetries times; each one's bytes to prog once it
// lands) and completes the upload.
func (c *Client) putParts(ctx context.Context, mp *keyParts, key []byte, prog *progress) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	etags := make([]string, len(mp.Parts))
	errs := make([]error, len(mp.Parts))
	sem := make(chan struct{}, UploadConc)
	var wg sync.WaitGroup
	for i, u := range mp.Parts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			lo := int64(i) * mp.PartBytes
			part := key[lo:min(lo+mp.PartBytes, int64(len(key)))]
			for try := 0; ; try++ {
				s, tag, _, err := c.rawCall(ctx, sized(UploadBase, len(part)), "PUT", u, part, "application/octet-stream")
				if err == nil && s == 200 && tag != "" {
					etags[i] = tag
					prog.add(len(part))
					return
				}
				if err == nil {
					err = fmt.Errorf("part %d: status %d", i+1, s)
				}
				if try >= PartRetries || ctx.Err() != nil || s == 403 { // 403: a wrong size or an expired link
					errs[i] = err
					cancel()
					return
				}
				if sleep(ctx, time.Duration(1<<try)*time.Second) != nil {
					errs[i] = err
					return
				}
			}
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	var cu completeUpload
	for i, t := range etags {
		cu.Parts = append(cu.Parts, completePart{PartNumber: i + 1, ETag: t})
	}
	x, _ := xml.Marshal(cu)
	s, _, b, err := c.rawCall(ctx, time.Minute, "POST", mp.Complete, x, "application/xml")
	if err != nil {
		return err
	}
	if s != 200 || strings.Contains(string(b), "<Error>") { // a failed complete may come back 200 with an Error body
		return fmt.Errorf("completing the key upload: status %d", s)
	}
	return nil
}
