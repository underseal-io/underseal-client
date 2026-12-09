// Package keystoretest is an in-memory keychain for tests.
package keystoretest

import (
	"sync"

	"underseal.dev/client/internal/keystore"
)

// Mem is an in-memory keychain; Err, when set, is returned by every call (a locked or absent keychain).
type Mem struct {
	mu    sync.Mutex
	items map[string]string
	Err   error
}

func (m *Mem) Get(s, u string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Err != nil {
		return "", m.Err
	}
	v, ok := m.items[s+"/"+u]
	if !ok {
		return "", keystore.ErrNotFound
	}
	return v, nil
}

func (m *Mem) Set(s, u, p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Err != nil {
		return m.Err
	}
	if m.items == nil {
		m.items = map[string]string{}
	}
	m.items[s+"/"+u] = p
	return nil
}

func (m *Mem) Delete(s, u string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Err != nil {
		return m.Err
	}
	if _, ok := m.items[s+"/"+u]; !ok {
		return keystore.ErrNotFound
	}
	delete(m.items, s+"/"+u)
	return nil
}

// SetErr makes every later call fail with err (nil: answer again).
func (m *Mem) SetErr(err error) {
	m.mu.Lock()
	m.Err = err
	m.mu.Unlock()
}
