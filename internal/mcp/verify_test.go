package mcp

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"underseal.dev/client/client"
	"underseal.dev/client/internal/keystore/keystoretest"
)

// TestVerifyTool: verify shows the kept last request in a code block with the plaintext check; with no
// request kept and no server to build a demo from, it says so as an error.
func TestVerifyTool(t *testing.T) {
	api := httptest.NewServer(http.NotFoundHandler()) // the demo cannot be built (a final 404, not a refused connection's half minute of retries)
	defer api.Close()
	t.Setenv("UNDERSEAL_API_URL", api.URL)
	dir := t.TempDir()
	c, err := client.Open(dir, client.Options{Keyring: &keystoretest.Mem{}, NoBrowser: true})
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { New(c, outW).Serve(inR); outW.Close() }()
	s := &session{t: t, in: inW, out: bufio.NewReader(outR)}
	s.call("initialize", `{"protocolVersion":"2025-06-18","capabilities":{}}`)
	if r := s.tool("verify", `{}`); !r.IsError || !strings.Contains(r.Content[0].Text, "no request sent yet") {
		t.Fatalf("verify with nothing kept: %+v", r)
	}

	body := binary.LittleEndian.AppendUint32(nil, 8)
	body = append(append(body, "sealed!!"...), make([]byte, 64)...)
	sum := sha256.Sum256(body)
	rec := client.WireRecord{Method: "POST", URL: "https://api.example/api/decisions", Question: `{"questions":{"q":{"instructions":"Q?","type":"noul"}}}`,
		BodyBytes: len(body), BodySHA256: hex.EncodeToString(sum[:]), Outcome: "answered",
		Texts: []client.TextCheck{{Bytes: 20, Windows: 1, Forms: []client.FormHit{{Form: "UTF-8", Searched: true}}}}}
	rb, _ := json.Marshal(rec)
	os.WriteFile(filepath.Join(dir, client.LastRecordFile), rb, 0o600)
	os.WriteFile(filepath.Join(dir, client.LastBodyFile), body, 0o600)
	r := s.tool("verify", `{"search":"sealed!!"}`)
	txt := r.Content[0].Text
	for _, want := range []string{"```\n", "POST https://api.example/api/decisions", "plaintext found: YES", `Sent readable: your questions, {"questions":{"q":{"instructions":"Q?","type":"noul"}}}`, "Sent encrypted: your state"} {
		if r.IsError || !strings.Contains(txt, want) {
			t.Fatalf("verify output lacks %q:\n%s", want, txt)
		}
	}
	if r := s.tool("verify", `{"search":"never in there"}`); !strings.Contains(r.Content[0].Text, "plaintext found: no") {
		t.Fatalf("verify search miss:\n%s", r.Content[0].Text)
	}
}
