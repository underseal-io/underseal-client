package keystore_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"underseal.dev/client/internal/keystore"
	"underseal.dev/client/internal/keystore/keystoretest"
)

func roundTrip(t *testing.T, k *keystore.Store) {
	t.Helper()
	defer k.Delete()
	m := bytes.Repeat([]byte{7}, 32)
	if err := k.Set(m); err != nil {
		t.Fatal(err)
	}
	if err := k.Set(m); err == nil {
		t.Fatal("overwrite allowed")
	}
	if got, err := k.Get(); err != nil || !bytes.Equal(got, m) {
		t.Fatalf("get: %v", err)
	}
	if err := k.SetCredential("us1_a"); err != nil {
		t.Fatal(err)
	}
	if err := k.SetCredential("us1_b"); err != nil { // replace
		t.Fatal(err)
	}
	if c, _ := k.Credential(); c != "us1_b" {
		t.Fatalf("credential %q", c)
	}
	if err := k.Delete(); err != nil {
		t.Fatal(err)
	}
	if got, _ := k.Get(); got != nil {
		t.Fatal("not deleted")
	}
}

func TestStore(t *testing.T) {
	k := keystore.Open(t.TempDir(), &keystoretest.Mem{}, "")
	if k.Kind() != "keychain" {
		t.Fatalf("kind %s", k.Kind())
	}
	roundTrip(t, k)
}

// TestUnavailable: a keychain that does not answer is "unavailable", before setup too: there is no
// file store to fall back to, so nothing secret is written anywhere.
func TestUnavailable(t *testing.T) {
	down := errors.New("dbus: no session bus")
	for _, recorded := range []string{"keychain", ""} {
		t.Run("recorded="+recorded, func(t *testing.T) {
			dir := t.TempDir()
			k := keystore.Open(dir, &keystoretest.Mem{Err: down}, recorded)
			if k.Kind() != "keychain" {
				t.Fatalf("kind %s (%s)", k.Kind(), k.Where())
			}
			if _, err := k.Get(); !errors.Is(err, keystore.ErrUnavailable) {
				t.Fatalf("get: %v", err)
			}
			if err := k.Set(bytes.Repeat([]byte{1}, 32)); !errors.Is(err, keystore.ErrUnavailable) {
				t.Fatalf("set: %v", err)
			}
			if ents, _ := os.ReadDir(dir); len(ents) != 0 {
				t.Fatalf("wrote %v", ents)
			}
		})
	}
	// a keychain that answers at open and fails later is unavailable too, not a missing key
	mem := &keystoretest.Mem{}
	k := keystore.Open(t.TempDir(), mem, "keychain")
	k.Set(bytes.Repeat([]byte{1}, 32))
	mem.SetErr(down)
	if m, err := k.Get(); m != nil || !errors.Is(err, keystore.ErrUnavailable) {
		t.Fatalf("get after the keychain locked: %v", err)
	}
}

// TestOldFile: a key an older client kept in files is never read or used; Delete (reset) removes the files.
func TestOldFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "device.key"), []byte("AAAA"), 0o600)
	os.WriteFile(filepath.Join(dir, "credential"), []byte("us1_x"), 0o600)
	k := keystore.Open(dir, &keystoretest.Mem{}, "file")
	if m, err := k.Get(); m != nil || !errors.Is(err, keystore.ErrOldFile) {
		t.Fatalf("get: %v", err)
	}
	if err := k.Set(bytes.Repeat([]byte{1}, 32)); !errors.Is(err, keystore.ErrOldFile) {
		t.Fatalf("set: %v", err)
	}
	if err := k.Delete(); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("left %v", ents)
	}
}

// TestKeychain uses the real OS keychain (opt in: UNDERSEAL_TEST_KEYCHAIN=1); the item is deleted afterwards.
func TestKeychain(t *testing.T) {
	if os.Getenv("UNDERSEAL_TEST_KEYCHAIN") == "" {
		t.Skip("set UNDERSEAL_TEST_KEYCHAIN=1 to write a throwaway item to the OS keychain")
	}
	k := keystore.Open(t.TempDir(), nil, "")
	if k.Kind() != "keychain" {
		t.Fatalf("no keychain: %s", k.Where())
	}
	roundTrip(t, k)
	t.Logf("ok: %s", k.Where())
}
