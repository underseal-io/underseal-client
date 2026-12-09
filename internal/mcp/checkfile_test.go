package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"underseal.dev/client/client"
)

// TestCheckFileTool: the advisory file check is listed as not a gate, and every answer says so;
// a file it cannot check says why; a check that cannot run is an error naming the cause and fix. (The checked paths,
// flagged and cached, are in client's TestCheckFile.)
func TestCheckFileTool(t *testing.T) {
	t.Setenv("UNDERSEAL_API_URL", "http://127.0.0.1:1")
	s := start(t, `{}`)
	if l := string(s.call("tools/list", `{}`)); !strings.Contains(l, `"check_file"`) || !strings.Contains(l, "not a gate") {
		t.Fatalf("tools/list: %s", l)
	}
	dir := t.TempDir()
	img := filepath.Join(dir, "a.jpg")
	os.WriteFile(img, []byte("\xff\xd8"), 0o600)
	txt := filepath.Join(dir, "a.txt")
	os.WriteFile(txt, []byte("hello"), 0o600)
	r := s.tool("check_file", `{"path":"`+img+`"}`)
	if r.IsError || r.Content[0].Text != NotChecked+"the file is an image or PDF, which Underseal can't check.\n"+client.NotAGate {
		t.Fatalf("image: %+v", r)
	}
	r = s.tool("check_file", `{"path":"`+txt+`"}`)
	if !r.IsError || !strings.HasPrefix(r.Content[0].Text, NotChecked+"couldn't check "+txt+" (Underseal isn't set up on this computer).\n") ||
		!strings.HasSuffix(r.Content[0].Text, client.NotAGate) {
		t.Fatalf("not set up: %+v", r)
	}
	if r := s.tool("check_file", `{"path":"a.txt"}`); !r.IsError || !strings.Contains(r.Content[0].Text, "full path") {
		t.Fatalf("relative: %+v", r)
	}
}
