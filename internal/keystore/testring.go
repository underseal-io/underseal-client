//go:build underseal_testring

// The test keyring: only in binaries built with -tags underseal_testring (an end-to-end test
// that runs the real client and must not touch the login keychain). Release builds (tools/build.sh) never set the
// tag, and TestReleaseRing checks they keep the OS keychain: a shipped client has no way to put a key in a file.
package keystore

import (
	"errors"
	"os"
	"path/filepath"
)

func init() {
	if d := os.Getenv("UNDERSEAL_TEST_KEYRING"); d != "" {
		defaultRing = dirRing(d)
	}
}

// dirRing keeps each item in its own file <dir>/<service>/<account>.
type dirRing string

func (d dirRing) path(s, u string) string { return filepath.Join(string(d), s, u) }

func (d dirRing) Get(s, u string) (string, error) {
	b, err := os.ReadFile(d.path(s, u))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	return string(b), err
}

func (d dirRing) Set(s, u, p string) error {
	if err := os.MkdirAll(filepath.Join(string(d), s), 0o700); err != nil {
		return err
	}
	return os.WriteFile(d.path(s, u), []byte(p), 0o600)
}

func (d dirRing) Delete(s, u string) error {
	err := os.Remove(d.path(s, u))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}
