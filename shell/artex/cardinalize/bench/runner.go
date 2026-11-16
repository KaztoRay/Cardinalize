package bench

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/cardinalize/models"
	"github.com/Autumn-27/artex/cardinalize/probe"
	"github.com/Autumn-27/artex/cardinalize/verification"
)

// Case is one labeled benchmark target.
type Case struct {
	Name       string
	Kind       string // sqli | xss | ssrf | redirect | lfi
	URL        string
	Param      string
	Vulnerable bool // ground truth: true = a validator MUST confirm it
}

// Outcome classifies a case result against ground truth.
type Outcome string

const (
	TruePositive  Outcome = "TP" // vulnerable and confirmed
	FalseNegative Outcome = "FN" // vulnerable but not confirmed (missed)
	TrueNegative  Outcome = "TN" // benign and not confirmed
	FalsePositive Outcome = "FP" // benign but confirmed (false alarm)
)

// CaseResult is one case's outcome.
type CaseResult struct {
	Case      Case
	Confirmed bool
	Status    models.VerificationStatus
	Outcome   Outcome
	Elapsed   time.Duration
}

// Report aggregates case results into detection/false-positive metrics.
type Report struct {
	Results           []CaseResult
	TP, FP, TN, FN    int
	DetectionRate     float64 // recall = TP / (TP+FN)
	FalsePositiveRate float64 // FP / (FP+TN)
	Precision         float64 // TP / (TP+FP)
}

// Options tunes a benchmark run.
type Options struct {
	Verify      *verification.VerifyConfig // nil → defaults
	Concurrency int                        // 0 → 4
	HTTP        *probe.HTTPTool            // nil → default tool
}

// Run executes every case through the full Verifier pipeline and returns the report.
func Run(cases []Case, opts Options) Report {
	conc := opts.Concurrency
	if conc <= 0 {
		conc = 4
	}
	http := opts.HTTP
	if http == nil {
		http = probe.NewHTTPTool(0)
	}
	if opts.Verify == nil {
		// A benchmark measures the validator's signal, not its reproducibility, so one
		// confirming run is enough — and it keeps the out-of-band SSRF waits bounded.
		opts.Verify = &verification.VerifyConfig{Reproductions: 1, MinSuccessRatio: 1.0, MinStrength: 0.5, PlausibleRatio: 0.34}
	}

	results := make([]CaseResult, len(cases))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i := range cases {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = runCase(cases[idx], opts.Verify, http)
		}(i)
	}
	wg.Wait()

	rep := Report{Results: results}
	for _, r := range results {
		switch r.Outcome {
		case TruePositive:
			rep.TP++
		case FalsePositive:
			rep.FP++
		case TrueNegative:
			rep.TN++
		case FalseNegative:
			rep.FN++
		}
	}
	if rep.TP+rep.FN > 0 {
		rep.DetectionRate = float64(rep.TP) / float64(rep.TP+rep.FN)
	}
	if rep.FP+rep.TN > 0 {
		rep.FalsePositiveRate = float64(rep.FP) / float64(rep.FP+rep.TN)
	}
	if rep.TP+rep.FP > 0 {
		rep.Precision = float64(rep.TP) / float64(rep.TP+rep.FP)
	}
	return rep
}

func runCase(c Case, vcfg *verification.VerifyConfig, http *probe.HTTPTool) CaseResult {
	start := time.Now()
	store, _ := verification.NewEvidenceStore("")
	v := verification.NewVerifier(store, vcfg)

	t := probe.Target{URL: c.URL, Param: c.Param, Method: "GET"}
	p, ok := probe.Build(c.Kind, t, http)
	status := models.StatusUnverified
	if ok {
		f := models.NewFinding(c.Name, c.Kind, models.SeverityHigh, models.NewTarget(c.URL))
		graded, err := v.Verify(*f, p, nil)
		if err == nil {
			status = graded.Status
		}
	}
	confirmed := status == models.StatusConfirmed

	var outcome Outcome
	switch {
	case c.Vulnerable && confirmed:
		outcome = TruePositive
	case c.Vulnerable && !confirmed:
		outcome = FalseNegative
	case !c.Vulnerable && confirmed:
		outcome = FalsePositive
	default:
		outcome = TrueNegative
	}
	return CaseResult{Case: c, Confirmed: confirmed, Status: status, Outcome: outcome, Elapsed: time.Since(start)}
}

// Markdown renders the report as a readable scorecard.
func (r Report) Markdown() string {
	var b strings.Builder
	b.WriteString("# Cardinalize validator benchmark\n\n")
	fmt.Fprintf(&b, "- Cases: **%d**  ·  TP %d · FP %d · TN %d · FN %d\n", len(r.Results), r.TP, r.FP, r.TN, r.FN)
	fmt.Fprintf(&b, "- **Detection rate (recall)**: %.1f%%\n", r.DetectionRate*100)
	fmt.Fprintf(&b, "- **False-positive rate**: %.1f%%\n", r.FalsePositiveRate*100)
	fmt.Fprintf(&b, "- **Precision**: %.1f%%\n\n", r.Precision*100)
	b.WriteString("| Case | Kind | Ground truth | Confirmed | Outcome | ms |\n")
	b.WriteString("|------|------|--------------|-----------|---------|----|\n")
	rows := append([]CaseResult{}, r.Results...)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Case.Name < rows[j].Case.Name })
	for _, c := range rows {
		gt := "benign"
		if c.Case.Vulnerable {
			gt = "vulnerable"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %v | %s | %d |\n",
			c.Case.Name, c.Case.Kind, gt, c.Confirmed, c.Outcome, c.Elapsed.Milliseconds())
	}
	return b.String()
}
