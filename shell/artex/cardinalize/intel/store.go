package intel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// Store persists the intelligence corpora. The file-backed implementation is the
// default; a Postgres-backed one can satisfy the same interface later.
type Store interface {
	UpsertCVEs(cves []CVE) (int, error)
	UpsertCWEs(cwes []CWE) (int, error)
	ReplaceKEV(entries []KEVEntry) (int, error)
	GetCVE(id string) (CVE, bool)
	GetCWE(id string) (CWE, bool)
	KEV() []KEVEntry
	Counts() (cve, cwe, kev int)
	LoadState() SyncState
	SaveState(SyncState) error
}

// FileStore is a JSON-file-backed Store under a directory.
type FileStore struct {
	dir  string
	mu   sync.RWMutex
	cves map[string]CVE
	cwes map[string]CWE
	kev  []KEVEntry
}

// NewFileStore opens (and loads) a file store under dir.
func NewFileStore(dir string) (*FileStore, error) {
	s := &FileStore{dir: dir, cves: map[string]CVE{}, cwes: map[string]CWE{}}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	_ = readJSON(filepath.Join(dir, "cve.json"), &s.cves)
	_ = readJSON(filepath.Join(dir, "cwe.json"), &s.cwes)
	_ = readJSON(filepath.Join(dir, "kev.json"), &s.kev)
	return s, nil
}

// UpsertCVEs merges CVEs by id and persists; returns how many were written.
func (s *FileStore) UpsertCVEs(cves []CVE) (int, error) {
	s.mu.Lock()
	for _, c := range cves {
		s.cves[c.ID] = c
	}
	n := len(cves)
	err := writeJSON(filepath.Join(s.dir, "cve.json"), s.cves)
	s.mu.Unlock()
	return n, err
}

// UpsertCWEs merges CWEs by id and persists.
func (s *FileStore) UpsertCWEs(cwes []CWE) (int, error) {
	s.mu.Lock()
	for _, c := range cwes {
		s.cwes[c.ID] = c
	}
	n := len(cwes)
	err := writeJSON(filepath.Join(s.dir, "cwe.json"), s.cwes)
	s.mu.Unlock()
	return n, err
}

// ReplaceKEV replaces the KEV catalog wholesale and persists.
func (s *FileStore) ReplaceKEV(entries []KEVEntry) (int, error) {
	s.mu.Lock()
	s.kev = entries
	err := writeJSON(filepath.Join(s.dir, "kev.json"), s.kev)
	s.mu.Unlock()
	return len(entries), err
}

// GetCVE returns a CVE by id.
func (s *FileStore) GetCVE(id string) (CVE, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.cves[id]
	return c, ok
}

// GetCWE returns a CWE by id.
func (s *FileStore) GetCWE(id string) (CWE, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.cwes[id]
	return c, ok
}

// KEV returns the KEV catalog.
func (s *FileStore) KEV() []KEVEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]KEVEntry, len(s.kev))
	copy(out, s.kev)
	return out
}

// Counts returns the current corpus sizes.
func (s *FileStore) Counts() (int, int, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.cves), len(s.cwes), len(s.kev)
}

// LoadState reads the persisted sync state.
func (s *FileStore) LoadState() SyncState {
	var st SyncState
	_ = readJSON(filepath.Join(s.dir, "state.json"), &st)
	return st
}

// SaveState persists the sync state.
func (s *FileStore) SaveState(st SyncState) error {
	return writeJSON(filepath.Join(s.dir, "state.json"), st)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
