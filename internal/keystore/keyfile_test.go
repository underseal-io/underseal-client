package keystore_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"underseal.dev/client/internal/keystore"
	"underseal.dev/client/internal/keystore/keystoretest"
)

var noBus = errors.New("dbus: no session bus")

// keyFileStore: a keychain that does not answer, before setup, with the key file store switched on at a temp root.
func keyFileStore(t *testing.T) (*keystore.Store, string, *keystoretest.Mem) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the key file store is Linux only")
	}
	root := filepath.Join(t.TempDir(), "xdg", "underseal", "keys")
	t.Cleanup(keystore.UseKeyFiles(root, "machine-a"))
	mem := &keystoretest.Mem{Err: noBus}
	return keystore.Open(t.TempDir(), mem, ""), root, mem
}

// TestKeyFile: Linux with no Secret Service sets up in key files only this user can read (0600 in a 0700 folder);
// they round trip, refuse an overwrite, and reset removes them and their folder.
func TestKeyFile(t *testing.T) {
	k, root, _ := keyFileStore(t)
	if k.Kind() != "keyfile" || !strings.Contains(k.Where(), root) {
		t.Fatalf("kind %s, where %s", k.Kind(), k.Where())
	}
	m := bytes.Repeat([]byte{7}, 32)
	if err := k.Set(m); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(root)
	if len(ents) != 1 {
		t.Fatalf("root holds %v", ents)
	}
	dir := filepath.Join(root, ents[0].Name())
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("folder mode %04o", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(dir, "device-key")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %04o", fi.Mode().Perm())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "device-key")); bytes.Contains(b, []byte("machine-a")) {
		t.Fatal("the raw machine id is in the key file")
	}
	if err := k.Delete(); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, k) // set, overwrite refused, credential, Delete
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reset left the folder: %v", err)
	}
}

// TestKeyFileReopen: once set up in a key file, the store is the key file whatever the keychain does later; a key
// set up in the keychain never falls back to a file (it is unavailable, and says the key is unchanged).
func TestKeyFileReopen(t *testing.T) {
	keyFileStore(t)
	mem := &keystoretest.Mem{Err: noBus}
	cfg := t.TempDir()
	m := bytes.Repeat([]byte{3}, 32)
	if err := keystore.Open(cfg, mem, "").Set(m); err != nil {
		t.Fatal(err)
	}
	mem.SetErr(nil) // the keychain answers now: the recorded key file still wins
	again := keystore.Open(cfg, mem, "keyfile")
	if got, err := again.Get(); err != nil || !bytes.Equal(got, m) || again.Kind() != "keyfile" {
		t.Fatalf("reopen: %v %s", err, again.Kind())
	}
	mem.SetErr(noBus)
	kc := keystore.Open(t.TempDir(), mem, "keychain")
	_, err := kc.Get()
	if kc.Kind() != "keychain" || !errors.Is(err, keystore.ErrUnavailable) || !strings.Contains(err.Error(), "unchanged") {
		t.Fatalf("set-up keychain: kind %s, %v", kc.Kind(), err)
	}
}

// TestKeyFileUnsafe: a file other users can read, a looser folder, a symlink, or a file made on another computer is
// refused and never read.
func TestKeyFileUnsafe(t *testing.T) {
	cases := map[string]func(dir string){
		"file 0644":      func(dir string) { os.Chmod(filepath.Join(dir, "device-key"), 0o644) },
		"folder 0755":    func(dir string) { os.Chmod(dir, 0o755) },
		"other computer": func(string) { keystore.SetMachineID("machine-b") },
		"symlink": func(dir string) {
			p := filepath.Join(dir, "device-key")
			os.Rename(p, p+".real")
			os.Symlink(p+".real", p)
		},
		"malformed value": func(dir string) { os.WriteFile(filepath.Join(dir, "device-key"), []byte("{}"), 0o600) },
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			k, root, _ := keyFileStore(t)
			if err := k.Set(bytes.Repeat([]byte{5}, 32)); err != nil {
				t.Fatal(err)
			}
			ents, _ := os.ReadDir(root)
			spoil(filepath.Join(root, ents[0].Name()))
			if m, err := k.Get(); m != nil || !errors.Is(err, keystore.ErrKeyFile) {
				t.Fatalf("get: %v", err)
			}
		})
	}
}

// TestUnavailableBeforeSetup: with no key file store (macOS, Windows, or a test keyring) a keychain that does not
// answer before setup is unavailable, and the message does not speak of a key that was never made.
func TestUnavailableBeforeSetup(t *testing.T) {
	k := keystore.Open(t.TempDir(), &keystoretest.Mem{Err: noBus}, "")
	if _, err := k.Get(); !errors.Is(err, keystore.ErrUnavailable) || strings.Contains(err.Error(), "unchanged") {
		t.Fatalf("get: %v", err)
	}
}
