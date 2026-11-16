package intel

import (
	"context"
	"log"
	"sync"
	"time"
)

// Feeder keeps the CVE/CWE/KEV corpora current by pulling from the sources and
// persisting through the store. KEV and CWE are refreshed in full (small/slow-moving);
// CVE is refreshed incrementally from the last high-water mark so a login never
// re-downloads the whole NVD corpus.
type Feeder struct {
	store   Store
	fetcher Fetcher
	// CWEMaxAge is how stale the CWE catalog may get before a full re-pull (default 7d).
	CWEMaxAge time.Duration

	mu      sync.Mutex
	running bool
	lastErr error
}

// NewFeeder builds a feeder over a store + fetcher.
func NewFeeder(store Store, fetcher Fetcher) *Feeder {
	return &Feeder{store: store, fetcher: fetcher, CWEMaxAge: 7 * 24 * time.Hour}
}

// Refresh updates all three corpora once (synchronous). Each source is best-effort:
// a failure in one is logged and does not abort the others. Returns the first error.
func (f *Feeder) Refresh(ctx context.Context) error {
	f.mu.Lock()
	if f.running {
		f.mu.Unlock()
		return nil // a refresh is already in flight
	}
	f.running = true
	f.mu.Unlock()
	defer func() { f.mu.Lock(); f.running = false; f.mu.Unlock() }()

	state := f.store.LoadState()
	var firstErr error
	note := func(err error) {
		if err != nil {
			log.Printf("[intel] source error: %v", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}

	// KEV — full replace (small catalog).
	if entries, version, released, err := f.fetcher.FetchKEV(ctx); err != nil {
		note(err)
	} else if n, err := f.store.ReplaceKEV(entries); err != nil {
		note(err)
	} else {
		state.KEVVersion, state.KEVReleased, state.KEVCount = version, released, n
	}

	// CVE — incremental from the high-water mark. A page error (e.g. an NVD 503
	// rate-limit mid-pagination) is best-effort: whatever pages succeeded are still
	// stored and the high-water advances to them, so the next login resumes from there.
	cves, highWater, cveErr := f.fetcher.FetchCVEsSince(ctx, state.CVELastModified)
	if _, err := f.store.UpsertCVEs(cves); err != nil {
		note(err)
	} else {
		state.CVELastModified = highWater
	}
	note(cveErr)

	// CWE — full pull when stale or empty.
	if time.Since(state.CWELastSync) > f.CWEMaxAge || state.CWECount == 0 {
		if cwes, version, err := f.fetcher.FetchCWEs(ctx); err != nil {
			note(err)
		} else if n, err := f.store.UpsertCWEs(cwes); err != nil {
			note(err)
		} else {
			state.CWEVersion, state.CWECount, state.CWELastSync = version, n, time.Now().UTC()
		}
	}

	cveN, _, _ := f.store.Counts()
	state.CVECount = cveN
	state.LastRefresh = time.Now().UTC()
	if err := f.store.SaveState(state); err != nil {
		note(err)
	}
	f.mu.Lock()
	f.lastErr = firstErr
	f.mu.Unlock()
	return firstErr
}

// RefreshAsync triggers a refresh in the background if one is not already running.
// ARTEX calls this on every login. A short timeout bounds a hung source.
func (f *Feeder) RefreshAsync() {
	f.mu.Lock()
	busy := f.running
	f.mu.Unlock()
	if busy {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := f.Refresh(ctx); err != nil {
			log.Printf("[intel] refresh finished with error: %v", err)
		} else {
			log.Printf("[intel] refresh complete")
		}
	}()
}

// Status reports the current sync state plus live counts and the last error (if any).
func (f *Feeder) Status() map[string]any {
	st := f.store.LoadState()
	cve, cwe, kev := f.store.Counts()
	f.mu.Lock()
	running := f.running
	var lastErr string
	if f.lastErr != nil {
		lastErr = f.lastErr.Error()
	}
	f.mu.Unlock()
	return map[string]any{
		"refreshing":   running,
		"last_refresh": st.LastRefresh,
		"last_error":   lastErr,
		"cve":          map[string]any{"count": cve, "high_water": st.CVELastModified},
		"cwe":          map[string]any{"count": cwe, "version": st.CWEVersion, "last_sync": st.CWELastSync},
		"kev":          map[string]any{"count": kev, "version": st.KEVVersion, "released": st.KEVReleased},
	}
}

// Store exposes the underlying store (for lookups by the API/engines).
func (f *Feeder) Store() Store { return f.store }
