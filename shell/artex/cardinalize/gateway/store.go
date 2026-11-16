package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// tokenStore is a keyed JSON file of OAuth records ({provider: record}). It is created
// 0600 and written atomically; a dedicated refresh lock serializes refreshes in-process.
type tokenStore struct {
	path        string
	mu          sync.Mutex
	refreshLock sync.Mutex
}

func newTokenStore(path string) *tokenStore { return &tokenStore{path: path} }

func (s *tokenStore) readAll() map[string]json.RawMessage {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return map[string]json.RawMessage{}
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return map[string]json.RawMessage{}
	}
	return m
}

func (s *tokenStore) writeAll(data map[string]json.RawMessage) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tok-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}

func (s *tokenStore) get(provider string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, ok := s.readAll()[provider]
	if !ok {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

func (s *tokenStore) put(provider string, record map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data := s.readAll()
	b, err := json.Marshal(record)
	if err != nil {
		return err
	}
	data[provider] = b
	return s.writeAll(data)
}

func (s *tokenStore) delete(provider string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data := s.readAll()
	if _, ok := data[provider]; !ok {
		return nil
	}
	delete(data, provider)
	if len(data) == 0 {
		return os.Remove(s.path)
	}
	return s.writeAll(data)
}
