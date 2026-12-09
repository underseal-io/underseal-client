package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// the CLI, the Claude Code plugin and the .mcpb share one config dir, so state.json has several writers. Each
// public call re-reads it first (reload), and a write takes state.lock, re-reads the file and replaces only the fields
// this call changed (save), so one process never writes back another's stale registration.

// field names a part of State that a call changed.
type field int

const (
	fDevice field = iota // the device key record
	fKey                 // the server registration
	fPins                // question-key pins (merged per API URL)
	fTLS                 // the TLS group last seen
	fOrg                 // the org setting last seen
)

// lockWait bounds how long a write waits for another process's; lockStale: a lock file older than this is left over
// from a killed process (a write holds it for milliseconds).
const lockWait, lockStale = 10 * time.Second, 30 * time.Second

func readState(dir string) (State, error) {
	var st State
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("state.json: %w", err)
	}
	return st, nil
}

// reload replaces the in-memory state with the file's (c.mu held); a read error keeps what is in memory.
func (c *Client) reload() {
	if st, err := readState(c.Dir); err == nil {
		c.tlsMu.Lock()
		c.st = st
		c.tlsMu.Unlock()
	}
}

// lockDir takes <dir>/state.lock (an exclusive create, portable to Windows). -> the release.
func lockDir(dir string) (func(), error) {
	p := filepath.Join(dir, "state.lock")
	for t0 := time.Now(); ; {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.WriteString(strconv.Itoa(os.Getpid()))
			f.Close()
			return func() { os.Remove(p) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		if fi, err := os.Stat(p); err == nil && time.Since(fi.ModTime()) > lockStale {
			os.Remove(p)
			continue
		}
		if time.Since(t0) > lockWait {
			return nil, fmt.Errorf("state.json is locked by another Underseal process (%s)", p)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// save writes the fields this call changed onto the file's current state, under state.lock (c.mu held); c.st becomes
// the merged state.
func (c *Client) save(fields ...field) error {
	unlock, err := lockDir(c.Dir)
	if err != nil {
		return err
	}
	defer unlock()
	disk, err := readState(c.Dir)
	if err != nil {
		return err
	}
	for _, f := range fields {
		switch f {
		case fDevice:
			disk.Device = c.st.Device
		case fKey:
			disk.Key = c.st.Key
		case fPins:
			if len(c.st.QuestionKey) > 0 {
				if disk.QuestionKey == nil {
					disk.QuestionKey = map[string]string{}
				}
				maps.Copy(disk.QuestionKey, c.st.QuestionKey)
			}
		case fTLS:
			disk.LastTLS = c.lastTLS()
		case fOrg:
			disk.Org = c.st.Org
		}
	}
	b, _ := json.MarshalIndent(disk, "", " ")
	tmp := filepath.Join(c.Dir, ".state.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(c.Dir, "state.json")); err != nil {
		return err
	}
	c.st = disk
	return nil
}
