package server

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"github.com/Autumn-27/artex/cardinalize/intel"
	"github.com/Autumn-27/artex/config"
)

// Cardinalize vulnerability-intelligence feeder (CVE / CWE / CISA KEV).
//
// A single feeder is shared process-wide. ARTEX triggers an incremental refresh on
// every successful login (cardinalizeIntel().RefreshAsync()) so the data stays current
// without re-downloading the whole NVD corpus each time. GET /api/intel/status exposes
// the sync state and corpus counts to the GUI.

var (
	intelOnce   sync.Once
	intelFeeder *intel.Feeder
)

func cardinalizeIntel() *intel.Feeder {
	intelOnce.Do(func() {
		dir := os.Getenv("CARDINALIZE_INTEL_DIR")
		if dir == "" {
			dir = filepath.Join(config.BaseDir(), "cardinalize-intel")
		}
		store, err := intel.NewFileStore(dir)
		if err != nil {
			log.Printf("[intel] store init failed (%v); intel disabled", err)
			return
		}
		intelFeeder = intel.NewFeeder(store, intel.NewHTTPFetcher(intel.DefaultEndpoints(), nil))
	})
	return intelFeeder
}

// refreshIntelOnLogin kicks off a background intel refresh after a successful login.
func refreshIntelOnLogin() {
	if f := cardinalizeIntel(); f != nil {
		f.RefreshAsync()
	}
}

func (s *Server) intelStatus(w http.ResponseWriter, r *http.Request) {
	f := cardinalizeIntel()
	if f == nil {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	status := f.Status()
	status["enabled"] = true
	writeJSON(w, 200, status)
}

// intelRefresh forces an immediate background refresh (operator-triggered).
func (s *Server) intelRefresh(w http.ResponseWriter, r *http.Request) {
	if f := cardinalizeIntel(); f != nil {
		f.RefreshAsync()
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
