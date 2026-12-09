package client

import (
	"context"
	"errors"
	"strings"
	"testing"

	"underseal.dev/client/internal/keystore"
	"underseal.dev/client/internal/keystore/keystoretest"
)

// TestKeychainUnavailable: a locked keychain is a plain problem, never a key-change alert.
func TestKeychainUnavailable(t *testing.T) {
	dir := t.TempDir()
	mem := &keystoretest.Mem{}
	c, err := Open(dir, Options{Keyring: mem, NoBrowser: true})
	if err != nil {
		t.Fatal(err)
	}
	pv, err := c.SetupPreview()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetupConfirm(pv.Token); err != nil {
		t.Fatal(err)
	}
	mem.SetErr(errors.New("dbus: no session bus"))
	for _, name := range []string{"same process", "new process"} {
		if name == "new process" {
			if c, err = Open(dir, Options{Keyring: mem, NoBrowser: true}); err != nil {
				t.Fatal(err)
			}
		}
		st := c.Status()
		if st.Alert != nil || !strings.Contains(st.Problem, "not available") || !strings.Contains(st.Problem, "key itself is unchanged") ||
			c.ks.Kind() != "keychain" {
			t.Fatalf("%s: status alert %+v problem %q store %s", name, st.Alert, st.Problem, c.ks.Kind())
		}
		_, alert, err := c.Decide(context.Background(), "", txt("x"), billing)
		if alert != nil || !errors.Is(err, keystore.ErrUnavailable) {
			t.Fatalf("%s: decide alert %+v err %v", name, alert, err)
		}
		if err := c.Reset(); !errors.Is(err, keystore.ErrUnavailable) || c.st.Device == nil {
			t.Fatalf("%s: reset with the keychain locked: %v", name, err)
		}
	}
	mem.SetErr(nil)
	if c, err = Open(dir, Options{Keyring: mem, NoBrowser: true}); err != nil { // the next process sees the unlocked keychain
		t.Fatal(err)
	}
	if st := c.Status(); st.Problem != "" || st.Alert != nil || st.Image != pv.Image {
		t.Fatalf("after unlock: %+v", st)
	}
}

// TestStatusNeverSetUp: on a computer that was never set up and has no keychain that answers, status says it is not
// set up and does not speak of a key "unchanged" (there is none).
func TestStatusNeverSetUp(t *testing.T) {
	c, err := Open(t.TempDir(), Options{Keyring: &keystoretest.Mem{Err: errors.New("dbus: no session bus")}, NoBrowser: true})
	if err != nil {
		t.Fatal(err)
	}
	txt := c.Status().Text()
	if !strings.Contains(txt, "not set up") || strings.Contains(txt, "unchanged") {
		t.Fatalf("status:\n%s", txt)
	}
}
