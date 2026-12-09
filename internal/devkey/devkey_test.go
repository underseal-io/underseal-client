package devkey

import (
	"bytes"
	"strings"
	"testing"
)

func TestDerive(t *testing.T) {
	master := bytes.Repeat([]byte{7}, 32)
	sk, fp, err := Derive(master)
	if err != nil {
		t.Fatal(err)
	}
	sk.Wipe()
	if !strings.HasPrefix(fp.Text, "us1:SHA256:") || fp.Image == "" {
		t.Fatal(fp)
	}
	if _, _, err := Derive(master[:31]); err == nil {
		t.Fatal("31-byte master")
	}
	if _, err := ServerKey(nil, &Plan{Preset: "other-preset"}); err == nil {
		t.Fatal("other preset plan")
	}
	if CRC32C([]byte("123456789")) != "4waSgw==" { // CRC-32C check value 0xE3069283
		t.Fatal(CRC32C([]byte("123456789")))
	}
}
