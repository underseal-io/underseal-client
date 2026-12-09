// Package keystore holds this device's secrets in the OS keychain: the 32-byte master seed (every secret key derives
// from it) and the server credential (us1_..., from the browser approval). macOS Keychain via /usr/bin/security,
// Windows Credential Manager, Linux Secret Service over D-Bus (github.com/zalando/go-keyring, pure Go).
//
// Linux with no Secret Service (a server, a container, an SSH-only machine): the key file store (keyfile.go), one
// file per item that only this user can read (0600, in a 0700 folder under the XDG config dir), bound to this
// computer's machine id. It is chosen only at setup, only when the keychain does not answer. The secret key is made
// on this computer and never leaves it: no export, no import, and a key file copied to another computer is refused.
//
// A key an older client kept in files in the config dir (device.key) is not read; reset deletes it.
package keystore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/zalando/go-keyring"
)

// Keyring is the OS keychain API (go-keyring's); tests pass a fake (keystoretest.Mem).
type Keyring interface {
	Get(service, user string) (string, error)
	Set(service, user, password string) error
	Delete(service, user string) error
}

// ErrNotFound is what a Keyring returns for a missing item.
var ErrNotFound = keyring.ErrNotFound

// ErrUnavailable: the OS keychain did not answer (locked over SSH, no D-Bus session). A Store set up in the keychain
// adds that the key itself is unchanged (it is not a key change); before setup there is no key to speak of.
var ErrUnavailable = errors.New("the OS keychain is not available right now (locked, or no desktop session); " +
	"unlock it or run from the desktop session and try again")

// unchanged is what a set-up keychain Store adds to ErrUnavailable.
const unchanged = " -- this computer's key itself is unchanged"

// ErrOldFile: an older client kept this computer's key in a file. That is no longer allowed and the key is not used.
var ErrOldFile = errors.New("this computer's key was kept in a file by an older client, which is no longer allowed; " +
	"run underseal reset (it deletes the file) and set up again")

// OS is the real keychain.
type OS struct{}

// defaultRing is the keychain a Store uses when the caller passes none: the OS keychain (only a binary built with
// -tags underseal_testring can swap it; see testring.go).
var defaultRing Keyring = OS{}

func (OS) Get(s, u string) (string, error) { return keyring.Get(s, u) }
func (OS) Set(s, u, p string) error        { return keyring.Set(s, u, p) }
func (OS) Delete(s, u string) error        { return keyring.Delete(s, u) }

// Store is one config dir's secrets.
type Store struct {
	kind string // "keychain"; "keyfile" (Linux with no keychain, keyfile.go); "file" only for an older client's key
	// files, which reset deletes and nothing reads
	where string // human description
	tag   string // per config dir: one key and one credential per config dir
	dir   string // the config dir (where an older client's files are); kind keyfile: the key file folder
	kr    Keyring
	down  error // the keychain did not answer: every access returns ErrUnavailable (kind file: ErrOldFile)
	setUp bool  // a key was recorded in this store at setup (ErrUnavailable then says the key is unchanged)
	// probe: Open's read of the master, answered to the first get of it (one keychain call a request, not two: each is
	// an exec of /usr/bin/security on macOS, ~30 ms)
	probe    string
	probeErr error
	probed   bool
}

// The items: the keychain account prefix, and the file an older client kept each in (reset deletes them).
const (
	itemMaster     = "device-key"
	itemCredential = "credential"
	service        = "underseal"
)

var oldFile = map[string]string{itemMaster: "device.key", itemCredential: "credential"}

func keychainName() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS Keychain (login keychain)"
	case "windows":
		return "Windows Credential Manager"
	default:
		return "Secret Service (D-Bus)"
	}
}

// Open is the store for config dir dir. recorded is the store this device's key was put in at setup ("keychain",
// "keyfile", "file" from an older client, or "" before setup). A keychain that does not answer is unavailable: every
// access says so. Before setup on Linux, the key file store takes its place (keyfile.go); a key set up in the
// keychain never moves to a file.
func Open(dir string, kr Keyring, recorded string) *Store {
	h := sha256.Sum256([]byte(dir))
	tag := hex.EncodeToString(h[:6])
	if kr == nil {
		kr = defaultRing
	}
	switch recorded {
	case "file":
		return &Store{kind: "file", where: "folder " + dir + " (an older client's key file: not used; reset deletes it)",
			tag: tag, dir: dir, kr: kr, down: ErrOldFile, setUp: true}
	case kindKeyFile:
		return openKeyFile(tag, true)
	}
	kc := &Store{kind: "keychain", where: fmt.Sprintf("%s, service %q, accounts %q and %q", keychainName(), service,
		itemMaster+"-"+tag, itemCredential+"-"+tag), tag: tag, dir: dir, kr: kr, setUp: recorded != ""}
	v, err := kr.Get(service, itemMaster+"-"+tag)
	kc.probe, kc.probeErr, kc.probed = v, err, true
	if err != nil && !errors.Is(err, ErrNotFound) {
		kc.down = err
		if recorded == "" && keyFileAllowed(kr) {
			return openKeyFile(tag, false)
		}
	}
	return kc
}

// unavailable wraps ErrUnavailable with the keychain's own error.
func (k *Store) unavailable(err error) error {
	if k.setUp {
		return fmt.Errorf("%w%s (%v)", ErrUnavailable, unchanged, err)
	}
	return fmt.Errorf("%w (%v)", ErrUnavailable, err)
}

func (k *Store) Kind() string  { return k.kind }
func (k *Store) Where() string { return k.where }

// get returns an item's value, or "" when none is stored.
func (k *Store) get(item string) (string, error) {
	switch {
	case k.kind == "file":
		return "", k.down
	case k.kind == kindKeyFile:
		return k.fileGet(item)
	case k.down != nil:
		return "", k.unavailable(k.down)
	}
	var v string
	var err error
	if item == itemMaster && k.probed {
		v, err, k.probe, k.probed = k.probe, k.probeErr, "", false
	} else {
		v, err = k.kr.Get(service, item+"-"+k.tag)
	}
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", k.unavailable(err)
	}
	return v, nil
}

// set stores an item (refuses to overwrite: a new key is a deliberate reset; a new credential deletes the old first).
func (k *Store) set(item, v string) error {
	if cur, err := k.get(item); err != nil {
		return err
	} else if cur != "" {
		return fmt.Errorf("%s already exists (%s)", item, k.where)
	}
	if k.kind == kindKeyFile {
		return k.fileSet(item, v)
	}
	if err := k.kr.Set(service, item+"-"+k.tag, v); err != nil {
		return k.unavailable(err)
	}
	return nil
}

func (k *Store) del(item string) error {
	if k.kind == "file" { // an older client's file: delete it
		err := os.Remove(filepath.Join(k.dir, oldFile[item]))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if k.kind == kindKeyFile {
		return k.fileDel(item)
	}
	if k.down != nil {
		return k.unavailable(k.down)
	}
	err := k.kr.Delete(service, item+"-"+k.tag)
	if err == nil || errors.Is(err, ErrNotFound) {
		return nil
	}
	return k.unavailable(err)
}

// Get returns the master, or (nil, nil) when none is stored.
func (k *Store) Get() ([]byte, error) {
	s, err := k.get(itemMaster)
	if err != nil || s == "" {
		return nil, err
	}
	m, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(m) != 32 {
		return nil, fmt.Errorf("stored device key is malformed")
	}
	return m, nil
}

// Set stores the master (refuses to overwrite).
func (k *Store) Set(master []byte) error {
	if err := k.set(itemMaster, base64.StdEncoding.EncodeToString(master)); err != nil {
		return err
	}
	k.setUp = true
	return nil
}

// Delete removes the stored master and credential (reset). Lost keys are not recoverable by design.
func (k *Store) Delete() error {
	if err := k.del(itemCredential); err != nil {
		return err
	}
	return k.del(itemMaster)
}

// Credential returns the stored server credential, or "".
func (k *Store) Credential() (string, error) { return k.get(itemCredential) }

// SetCredential replaces the stored credential ("" deletes it).
func (k *Store) SetCredential(c string) error {
	if k.kind == "file" {
		return k.down
	}
	if err := k.del(itemCredential); err != nil || c == "" {
		return err
	}
	return k.set(itemCredential, c)
}
