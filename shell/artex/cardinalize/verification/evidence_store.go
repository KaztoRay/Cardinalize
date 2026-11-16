// Package verification is Cardinalize's anti-hallucination core: the LLM proposes
// hypotheses; a deterministic verifier decides. A Finding can only become Confirmed
// by passing reproducible, evidence-backed verification here — never because a model
// said so. This is the Go port of the Python cardinalize.verification.
package verification

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/Autumn-27/artex/cardinalize/models"
)

// EvidenceStore is the sole holder of evidence artifacts. A finding may only cite
// evidence ids that exist here; a citation to a non-existent id is treated as a
// hallucination. Stored evidence is sealed with a content hash.
type EvidenceStore struct {
	mu          sync.RWMutex
	items       map[string]models.Evidence
	persistPath string
}

// NewEvidenceStore returns an in-memory store. A non-empty persistPath enables
// append-only JSONL persistence and loads any existing file.
func NewEvidenceStore(persistPath string) (*EvidenceStore, error) {
	s := &EvidenceStore{items: map[string]models.Evidence{}, persistPath: persistPath}
	if persistPath != "" {
		if _, err := os.Stat(persistPath); err == nil {
			if err := s.load(); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

// Add seals the evidence, stores it, persists it (if enabled) and returns its id.
func (s *EvidenceStore) Add(evidence models.Evidence) (string, error) {
	sealed := evidence.Sealed()
	s.mu.Lock()
	s.items[sealed.ID] = sealed
	s.mu.Unlock()
	if s.persistPath != "" {
		if err := s.append(sealed); err != nil {
			return sealed.ID, err
		}
	}
	return sealed.ID, nil
}

// Get returns the evidence for an id, and whether it exists.
func (s *EvidenceStore) Get(id string) (models.Evidence, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.items[id]
	return e, ok
}

// Contains reports whether an evidence id is present.
func (s *EvidenceStore) Contains(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.items[id]
	return ok
}

// Len returns how many evidence artifacts are stored.
func (s *EvidenceStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.items)
}

// ValidateCitations enforces evidence-or-nothing: returns (allExist, missingIDs).
// A finding citing no evidence, or any missing id, fails.
func (s *EvidenceStore) ValidateCitations(finding models.Finding) (bool, []string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var missing []string
	for _, eid := range finding.EvidenceIDs {
		if _, ok := s.items[eid]; !ok {
			missing = append(missing, eid)
		}
	}
	return len(missing) == 0 && len(finding.EvidenceIDs) > 0, missing
}

func (s *EvidenceStore) append(e models.Evidence) error {
	if dir := filepath.Dir(s.persistPath); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(s.persistPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return err
}

func (s *EvidenceStore) load() error {
	f, err := os.Open(s.persistPath)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev models.Evidence
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		s.items[ev.ID] = ev
	}
	return sc.Err()
}
