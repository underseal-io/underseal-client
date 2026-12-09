//go:build !underseal_testring

package keystore

import (
	"os"
	"strings"
	"testing"
)

// TestReleaseRing: without the test tag the store is the OS keychain whatever the environment says,
// and the release build never sets the tag.
func TestReleaseRing(t *testing.T) {
	t.Setenv("UNDERSEAL_TEST_KEYRING", t.TempDir())
	if _, ok := defaultRing.(OS); !ok {
		t.Fatalf("default keyring %T", defaultRing)
	}
	if k := Open(t.TempDir(), nil, ""); k.kr != (OS{}) {
		t.Fatalf("store keyring %T", k.kr)
	}
	b, err := os.ReadFile("../../tools/build.sh")
	if err != nil || strings.Contains(string(b), "underseal_testring") {
		t.Fatal("tools/build.sh sets the test keyring tag", err)
	}
}
