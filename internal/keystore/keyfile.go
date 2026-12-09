package keystore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The key file store: Linux with no Secret Service only (a server, a container, an SSH-only machine). Each item is
// one file <XDG config dir>/underseal/keys/<tag>/<item>, mode 0600 in a 0700 folder, owned by this user, holding the
// value and a hash of this computer's machine id. A file that another user can read, that is not a plain file, that
// someone else owns, or that was made on another computer is refused (never read): the secret key stays on the
// computer that made it.

const kindKeyFile = "keyfile"

// keyFileRoot is the folder the key file store lives under (tests point it at a temp dir).
var keyFileRoot = func() (string, error) {
	d, err := os.UserConfigDir() // $XDG_CONFIG_HOME, else ~/.config
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "underseal", "keys"), nil
}

// keyFileAllowed: the key file store stands in for the real OS keychain on Linux only (a test keyring never falls
// back, so a test never writes a key file by accident; tests of this store switch it on).
var keyFileAllowed = func(kr Keyring) bool { _, real := kr.(OS); return real && runtime.GOOS == "linux" }

// machineID is this computer's id (systemd /etc/machine-id, else D-Bus's copy); "" when it has none.
var machineID = func() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "" {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

// ErrKeyFile: the key file is not safe to use (another user can read it, it is not a plain file, someone else owns
// it, or it was made on another computer). It is never read.
var ErrKeyFile = errors.New("this computer's key file is not safe to use")

// keyFile is what one item's file holds.
type keyFile struct {
	Machine string `json:"machine"` // sha256 of the machine id, first 16 bytes hex; "" when the computer has none
	Value   string `json:"value"`
}

func machineTag() string {
	id := machineID()
	if id == "" {
		return ""
	}
	h := sha256.Sum256([]byte("underseal key file\x00" + id))
	return hex.EncodeToString(h[:16])
}

func openKeyFile(tag string, setUp bool) *Store {
	k := &Store{kind: kindKeyFile, tag: tag, setUp: setUp}
	root, err := keyFileRoot()
	if err != nil {
		k.where, k.down = "a key file (no config folder: "+err.Error()+")", err
		return k
	}
	k.dir = filepath.Join(root, tag)
	k.where = "key file in " + k.dir + " (only you can read it; it stays on this computer)"
	return k
}

func (k *Store) filePath(item string) string { return filepath.Join(k.dir, item) }

// fileGet reads an item, or "" when there is none. Unsafe files are refused, not read.
func (k *Store) fileGet(item string) (string, error) {
	if k.down != nil {
		return "", k.down
	}
	p := k.filePath(item)
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if err := k.fileSafe(p, fi); err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	var f keyFile
	if err := json.Unmarshal(b, &f); err != nil || f.Value == "" {
		return "", fmt.Errorf("%w: %s is malformed", ErrKeyFile, p)
	}
	if f.Machine != machineTag() {
		return "", fmt.Errorf("%w: %s was made on another computer (a key never moves between computers; "+
			"run underseal reset, then set up again on this one)", ErrKeyFile, p)
	}
	return f.Value, nil
}

// fileSafe: the folder is 0700 and the file 0600, both plain and owned by this user.
func (k *Store) fileSafe(p string, fi fs.FileInfo) error {
	di, err := os.Lstat(k.dir)
	if err != nil {
		return err
	}
	switch {
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%w: %s is not a plain file", ErrKeyFile, p)
	case !di.IsDir():
		return fmt.Errorf("%w: %s is not a plain folder", ErrKeyFile, k.dir)
	case fi.Mode().Perm() != 0o600:
		return fmt.Errorf("%w: %s has mode %04o, want 0600 (chmod 600 it if you made it so)", ErrKeyFile, p, fi.Mode().Perm())
	case di.Mode().Perm() != 0o700:
		return fmt.Errorf("%w: %s has mode %04o, want 0700 (chmod 700 it if you made it so)", ErrKeyFile, k.dir, di.Mode().Perm())
	case !ownedByMe(fi) || !ownedByMe(di):
		return fmt.Errorf("%w: %s is owned by another user", ErrKeyFile, p)
	}
	return nil
}

// fileSet writes an item, never over an existing one: a temp file (0600) in the folder, synced, then linked into
// place (link fails when the name exists).
func (k *Store) fileSet(item, v string) error {
	if k.down != nil {
		return k.down
	}
	if err := os.MkdirAll(k.dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(k.dir, 0o700); err != nil { // MkdirAll leaves an existing folder's mode as it was
		return err
	}
	b, _ := json.Marshal(keyFile{Machine: machineTag(), Value: v})
	tmp, err := os.CreateTemp(k.dir, "."+item+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), k.filePath(item)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists (%s)", item, k.where)
		}
		return err
	}
	return nil
}

// fileDel removes an item (and the folder once it is empty).
func (k *Store) fileDel(item string) error {
	if k.dir == "" {
		return k.down
	}
	if err := os.Remove(k.filePath(item)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	os.Remove(k.dir) // fails while the other item is there
	return nil
}
