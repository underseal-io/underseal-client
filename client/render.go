package client

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// RenderState is the one rendering of a state to the plaintext the client encrypts (PROTOCOL.md "The state
// plaintext"; vectors/state-render.json). The client never rewrites your data (no
// structured format is picked; reading it is not the client's job):
//   - a JSON string, or an object of exactly one field holding a string ({"text": "..."}): that string's UTF-8 bytes;
//   - anything else: the caller's own bytes for the state value, exactly as given (a json.RawMessage or []byte: no
//     re-marshal, no canonical form, no key sorting, no whitespace change). A Go value (a map, a struct) has no bytes
//     of its own, so it is encoding/json's (no HTML escaping, no trailing newline).
//
// -> the plaintext.
func RenderState(state any) ([]byte, error) {
	b, _, err := renderState(state)
	return b, err
}

// renderState is RenderState plus the plaintext's text bytes (all of it: nothing is added).
func renderState(state any) ([]byte, int, error) {
	var raw []byte
	switch x := state.(type) {
	case string:
		return []byte(x), len(x), nil
	case json.RawMessage:
		raw = x
	case []byte:
		raw = x
	default:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(state); err != nil {
			return nil, 0, fmt.Errorf("state: %w", err)
		}
		raw = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	}
	if !json.Valid(raw) {
		return nil, 0, fmt.Errorf("state: not one JSON value (plain text: {\"text\": \"...\"})")
	}
	if s, ok := singleString(raw); ok {
		return []byte(s), len(s), nil
	}
	out := bytes.Clone(raw) // exactly as given
	return out, len(out), nil
}

// singleString: raw (valid JSON) is a string, or an object of exactly one field holding a string -> that string.
func singleString(raw []byte) (string, bool) {
	var s string
	if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '"' {
		return s, json.Unmarshal(t, &s) == nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != 1 {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(raw)) // one field: a duplicate key would show as one map entry
	n := 0
	dec.Token()
	for dec.More() {
		dec.Token()
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return "", false
		}
		n++
	}
	for _, v := range m {
		if t := bytes.TrimSpace(v); n == 1 && len(t) > 0 && t[0] == '"' && json.Unmarshal(t, &s) == nil {
			return s, true
		}
	}
	return "", false
}
