package server

import (
	"net/http"
	"sync"
	"time"

	"github.com/Autumn-27/artex/cardinalize/bench"
)

// Cardinalize validator benchmark — exposes the deterministic-probe scorecard
// (detection rate, false-positive rate, precision) to the GUI. The run is async
// (the out-of-band SSRF checks take a few seconds), with the last result cached;
// the GUI polls GET /api/cardinalize/benchmark and triggers POST .../run.

type benchmarkState struct {
	mu        sync.Mutex
	running   bool
	ranAt     time.Time
	report    *bench.Report
	lastError string
}

var benchmark benchmarkState

func (s *Server) cardinalizeBenchmarkStatus(w http.ResponseWriter, r *http.Request) {
	benchmark.mu.Lock()
	running, ranAt, rep, lastErr := benchmark.running, benchmark.ranAt, benchmark.report, benchmark.lastError
	benchmark.mu.Unlock()

	out := map[string]any{"running": running, "ran_at": ranAt, "last_error": lastErr}
	if rep != nil {
		out["summary"] = map[string]any{
			"cases":               len(rep.Results),
			"tp":                  rep.TP,
			"fp":                  rep.FP,
			"tn":                  rep.TN,
			"fn":                  rep.FN,
			"detection_rate":      rep.DetectionRate,
			"false_positive_rate": rep.FalsePositiveRate,
			"precision":           rep.Precision,
		}
		cases := make([]map[string]any, 0, len(rep.Results))
		for _, c := range rep.Results {
			cases = append(cases, map[string]any{
				"name":       c.Case.Name,
				"kind":       c.Case.Kind,
				"vulnerable": c.Case.Vulnerable,
				"confirmed":  c.Confirmed,
				"outcome":    string(c.Outcome),
				"ms":         c.Elapsed.Milliseconds(),
			})
		}
		out["cases"] = cases
		out["markdown"] = rep.Markdown()
	}
	writeJSON(w, 200, out)
}

func (s *Server) cardinalizeBenchmarkRun(w http.ResponseWriter, r *http.Request) {
	benchmark.mu.Lock()
	if benchmark.running {
		benchmark.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true, "already_running": true})
		return
	}
	benchmark.running = true
	benchmark.lastError = ""
	benchmark.mu.Unlock()

	go func() {
		lab := bench.NewLab()
		defer lab.Close()
		rep := bench.Run(lab.DefaultCases(), bench.Options{})
		benchmark.mu.Lock()
		benchmark.report = &rep
		benchmark.ranAt = time.Now().UTC()
		benchmark.running = false
		benchmark.mu.Unlock()
	}()
	writeJSON(w, 200, map[string]any{"ok": true})
}
