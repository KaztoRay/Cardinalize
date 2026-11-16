package bench

import (
	"strings"
	"testing"
)

func TestBenchmarkLabPerfectScore(t *testing.T) {
	lab := NewLab()
	defer lab.Close()

	rep := Run(lab.DefaultCases(), Options{})

	if len(rep.Results) != 10 {
		t.Fatalf("expected 10 cases, got %d", len(rep.Results))
	}
	// Every vulnerable endpoint must be confirmed, every benign one must not —
	// i.e. 100%% detection and 0%% false positives on the lab.
	if rep.DetectionRate != 1.0 {
		t.Fatalf("detection rate = %.2f, want 1.0 (misses: FN=%d)\n%s", rep.DetectionRate, rep.FN, rep.Markdown())
	}
	if rep.FalsePositiveRate != 0.0 {
		t.Fatalf("false-positive rate = %.2f, want 0.0 (FP=%d)\n%s", rep.FalsePositiveRate, rep.FP, rep.Markdown())
	}
	if rep.Precision != 1.0 {
		t.Fatalf("precision = %.2f, want 1.0", rep.Precision)
	}
	md := rep.Markdown()
	if !strings.Contains(md, "Detection rate") || !strings.Contains(md, "False-positive rate") {
		t.Fatal("report should render detection + false-positive metrics")
	}
}

func TestBenchmarkPerClassOutcomes(t *testing.T) {
	lab := NewLab()
	defer lab.Close()
	rep := Run(lab.DefaultCases(), Options{Concurrency: 2})
	byName := map[string]CaseResult{}
	for _, r := range rep.Results {
		byName[r.Case.Name] = r
	}
	for _, name := range []string{"sqli", "xss", "redirect", "lfi", "ssrf"} {
		if got := byName[name+"-vuln"].Outcome; got != TruePositive {
			t.Fatalf("%s-vuln outcome = %s, want TP", name, got)
		}
		if got := byName[name+"-safe"].Outcome; got != TrueNegative {
			t.Fatalf("%s-safe outcome = %s, want TN", name, got)
		}
	}
}
