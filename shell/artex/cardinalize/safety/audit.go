package safety

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// genesis is the previous-hash of the first audit entry.
const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditLog is an append-only, hash-chained log. Every entry's hash includes the
// previous entry's hash, so any later edit/delete/reorder breaks the chain and is
// detectable with Verify. Each write is flushed and fsync'd so it survives a crash.
type AuditLog struct {
	path     string
	lastHash string
}

// NewAuditLog opens (creating parent dirs for) the log at path and reads the tail
// hash so new entries chain onto the existing file.
func NewAuditLog(path string) (*AuditLog, error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	a := &AuditLog{path: path}
	a.lastHash = a.tailHash()
	return a, nil
}

// Path returns the log file path.
func (a *AuditLog) Path() string { return a.path }

func (a *AuditLog) tailHash() string {
	f, err := os.Open(a.path)
	if err != nil {
		return genesis
	}
	defer f.Close()
	last := genesis
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if h, ok := entry["hash"].(string); ok {
			last = h
		}
	}
	return last
}

// canonical renders a map as compact JSON with sorted keys (Go's encoding/json
// sorts map keys), matching the Python canonicalization so the chain is stable.
func canonical(obj map[string]any) (string, error) {
	b, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Record appends one event with its payload and returns the new entry hash.
func (a *AuditLog) Record(event string, payload map[string]any) (string, error) {
	entry := map[string]any{
		"ts":      time.Now().UTC().Format(time.RFC3339Nano),
		"event":   event,
		"payload": payload,
		"prev":    a.lastHash,
	}
	body, err := canonical(entry)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(a.lastHash + body))
	entryHash := hex.EncodeToString(sum[:])
	entry["hash"] = entryHash
	line, err := canonical(entry)
	if err != nil {
		return "", err
	}

	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.WriteString(line + "\n"); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	a.lastHash = entryHash
	return entryHash, nil
}

// Verify re-walks the chain and reports the first break, if any.
func (a *AuditLog) Verify() (bool, string) {
	f, err := os.Open(a.path)
	if err != nil {
		return true, "empty log"
	}
	defer f.Close()
	prev := genesis
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	i := 0
	for sc.Scan() {
		raw := strings.TrimSpace(sc.Text())
		if raw == "" {
			continue
		}
		i++
		var entry map[string]any
		if err := json.Unmarshal([]byte(raw), &entry); err != nil {
			return false, fmt.Sprintf("line %d: not valid JSON", i)
		}
		stored, _ := entry["hash"].(string)
		delete(entry, "hash")
		if p, _ := entry["prev"].(string); p != prev {
			return false, fmt.Sprintf("line %d: prev-hash mismatch", i)
		}
		body, err := canonical(entry)
		if err != nil {
			return false, fmt.Sprintf("line %d: cannot re-encode", i)
		}
		sum := sha256.Sum256([]byte(prev + body))
		if hex.EncodeToString(sum[:]) != stored {
			return false, fmt.Sprintf("line %d: content hash mismatch (tampered)", i)
		}
		prev = stored
	}
	return true, "audit chain intact"
}
