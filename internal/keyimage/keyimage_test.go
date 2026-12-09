package keyimage

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

// TestOpenSSH: the image is identical to ssh-keygen -lv for public keys made by ssh-keygen (testdata/*.pub, *.lv).
func TestOpenSSH(t *testing.T) {
	for _, k := range []string{"k", "k2", "k3", "kr"} {
		pub, _ := os.ReadFile("testdata/" + k + ".pub")
		lv, _ := os.ReadFile("testdata/" + k + ".lv")
		f := strings.Fields(string(pub))
		blob, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.SplitN(strings.TrimRight(string(lv), "\n"), "\n", 2)
		h := strings.Fields(lines[0]) // bits SHA256:... comment (TYPE)
		d := sha256.Sum256(blob)
		if "SHA256:"+base64.RawStdEncoding.EncodeToString(d[:]) != h[1] {
			t.Fatalf("%s: digest text", k)
		}
		typ := strings.Trim(h[len(h)-1], "()")
		if got := Randomart("SHA256", d[:], typ+" "+h[0]); got != lines[1] {
			t.Fatalf("%s:\n%s\nwant\n%s", k, got, lines[1])
		}
	}
}

func TestOf(t *testing.T) {
	f := Of([]byte("x"))
	if !strings.HasPrefix(f.Image, "+-[UNDERSEAL KEY]-+\n") || !strings.HasSuffix(f.Image, "+----[SHA256]-----+") ||
		!strings.HasPrefix(f.Text, "us1:SHA256:") || len(f.Text) != len("us1:SHA256:")+43 {
		t.Fatalf("%s\n%s", f.Image, f.Text)
	}
	t.Logf("\n%s  %s\n%s", f.Image, f.Text, SideBySide("registered", f.Image, "now", Of([]byte("y")).Image))
}
