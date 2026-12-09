package pqc

import (
	"strings"
	"testing"
)

// TestHello: the client's first hello parses, offers X25519MLKEM768 alone (group 4588, no classical group) over
// TLS 1.3 with SNI, and is stable.
func TestHello(t *testing.T) {
	var first string
	for range 2 {
		b, err := Hello()
		if err != nil {
			t.Fatal(err)
		}
		s, err := JA3(b)
		if err != nil {
			t.Fatal(err)
		}
		if f := strings.Split(s, ","); len(f) != 5 || f[0] != "771" || f[3] != "4588" || !PQOnly(s) || !strings.HasPrefix(f[2], "0-") {
			t.Fatalf("JA3 %q: want version 771, SNI (0) first, group 4588 alone", s)
		}
		if first != "" && s != first {
			t.Fatalf("unstable hello: %q then %q", first, s)
		}
		first = s
	}
	if _, err := JA3([]byte{22, 3, 1}); err == nil {
		t.Fatal("a short record parsed")
	}
	if PQOnly("771,4865,0-10-43-51,4589-29,0") || PQOnly("771,4865,0-10-51,4589,0") || !PQOnly("771,4865,0-10-43-51,4589,0") ||
		!PQOnly("771,4865,0-10-43-51,4588,0") || PQOnly("771,4865,0-10-43-51,4588-29,0") || PQOnly("771,4865,0-10-43-51,4588-4589,0") ||
		PQOnly("771,4865,0-10-43-51,4587,0") || PQOnly("771,4865,0-10-43-51,29,0") { // one PQ hybrid of Groups alone
		t.Fatal("PQOnly")
	}
	if JA3Hash("771,4865-4866-4867,0-11-65281-23-18-5-10-13-50-16-43-51,4588,0") != "7f34482cefc57124e5b8493942518828" {
		t.Fatal("JA3Hash")
	}
}
