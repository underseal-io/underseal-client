package client

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"underseal.dev/client/internal/pqc"
)

// fakeStore is a key store's multipart and single PUT: parts by number (each must be exactly its size), complete
// assembles them in order when every ETag matches. failPart answers 500 to that part's first try.
type fakeStore struct {
	mu       sync.Mutex
	parts    map[int][]byte
	obj      []byte
	single   int32
	tries    map[int]int
	failPart int
	size     func(n int) int
}

func (f *fakeStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	tag := func(b []byte) string { return fmt.Sprintf(`"%08x"`, crc32.ChecksumIEEE(b)) }
	switch {
	case r.Method == "PUT" && r.URL.Path == "/single":
		atomic.AddInt32(&f.single, 1)
		f.obj = b
	case r.Method == "PUT":
		n, _ := strconv.Atoi(r.URL.Query().Get("partNumber"))
		f.tries[n]++
		if n == f.failPart && f.tries[n] == 1 {
			w.WriteHeader(500)
			return
		}
		if len(b) != f.size(n) {
			w.WriteHeader(403)
			return
		}
		f.parts[n] = b
		w.Header().Set("ETag", tag(b))
	case r.Method == "POST":
		var c completeUpload
		if xml.Unmarshal(b, &c) != nil {
			w.WriteHeader(400)
			return
		}
		var all []byte
		for i, p := range c.Parts {
			if p.PartNumber != i+1 || p.ETag != tag(f.parts[p.PartNumber]) {
				io.WriteString(w, "<Error><Code>InvalidPart</Code></Error>") // a store may answer 200 with an error body
				return
			}
			all = append(all, f.parts[p.PartNumber]...)
		}
		f.obj = all
	}
}

func TestPutKeyMultipart(t *testing.T) {
	key := make([]byte, 5*1000+17)
	for i := range key {
		key[i] = byte(i * 31)
	}
	const pb = 1000
	fs := &fakeStore{parts: map[int][]byte{}, tries: map[int]int{}, failPart: 3,
		size: func(n int) int { return min(pb, len(key)-(n-1)*pb) }}
	srv := httptest.NewServer(fs)
	defer srv.Close()
	mp := &keyParts{UploadID: "u1", PartBytes: pb, Complete: srv.URL + "/obj?uploadId=u1"}
	for i := 1; i <= 6; i++ {
		mp.Parts = append(mp.Parts, fmt.Sprintf("%s/obj?partNumber=%d&uploadId=u1", srv.URL, i))
	}
	defer func(f func(context.Context, time.Duration) error) { sleep = f }(sleep)
	sleep = func(context.Context, time.Duration) error { return nil }
	c := &Client{cfg: Config{APIURL: srv.URL}, tracker: &pqc.Tracker{}}
	if err := c.putKey(context.Background(), srv.URL+"/single", mp, key); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fs.obj, key) || atomic.LoadInt32(&fs.single) != 0 || fs.tries[3] != 2 {
		t.Fatalf("multipart: %d bytes, single %d, part 3 tries %d", len(fs.obj), fs.single, fs.tries[3])
	}
	// parts that do not cover the key, or a complete the store refuses: the single PUT
	fs.obj = nil
	if err := c.putKey(context.Background(), srv.URL+"/single", &keyParts{PartBytes: pb, Parts: mp.Parts[:2], Complete: mp.Complete}, key); err != nil || atomic.LoadInt32(&fs.single) != 1 || !bytes.Equal(fs.obj, key) {
		t.Fatalf("short parts: %v single %d", err, fs.single)
	}
	fs.mu.Lock()
	fs.size = func(int) int { return -1 } // every part refused (403): no retries, single PUT
	fs.tries = map[int]int{}
	fs.failPart = 0
	fs.mu.Unlock()
	if err := c.putKey(context.Background(), srv.URL+"/single", mp, key); err != nil || atomic.LoadInt32(&fs.single) != 2 {
		t.Fatalf("refused parts: %v single %d", err, fs.single)
	}
	fs.mu.Lock() // a part cancelled after the first 403 may still be landing on the store
	for n, k := range fs.tries {
		if k != 1 {
			t.Fatalf("part %d retried after a 403: %d tries", n, k)
		}
	}
	fs.mu.Unlock()
	if (&keyParts{}).ok(1) || !mp.ok(len(key)) || mp.ok(len(key)+pb) || !strings.Contains(UploadHeader, "Upload") {
		t.Fatal("ok()")
	}
}
