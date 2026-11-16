package codereview

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// a file with an obvious SQL injection
	vuln := `package db
func lookup(id string) string {
	q := "SELECT * FROM users WHERE id = '" + id + "'"
	return query(q)
}`
	if err := os.WriteFile(filepath.Join(dir, "db.go"), []byte(vuln), 0o644); err != nil {
		t.Fatal(err)
	}
	// a benign file
	if err := os.WriteFile(filepath.Join(dir, "safe.go"), []byte("package x\nfunc add(a,b int) int { return a+b }"), 0o644); err != nil {
		t.Fatal(err)
	}
	// a skipped dir
	_ = os.MkdirAll(filepath.Join(dir, "node_modules", "pkg"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "node_modules", "pkg", "x.js"), []byte("var x = eval(input)"), 0o644)
	return dir
}

// detection returns a SQLi finding only for the file that concatenates into a query.
func fakeDetect(_ context.Context, _ string, user string) (string, error) {
	if strings.Contains(user, `"SELECT * FROM users WHERE id = '" + id`) {
		return "```json\n[{\"line\":3,\"vuln_class\":\"sqli\",\"cwe\":\"CWE-89\",\"severity\":\"high\"," +
			"\"title\":\"SQL injection in lookup\",\"description\":\"id concatenated into query\",\"snippet\":\"q := ...\"}]\n```", nil
	}
	return "[]", nil
}

func fakeVerifyConfirm(_ context.Context, _ string, _ string) (string, error) {
	return `{"verdict":"confirmed","reason":"id flows unsanitized into the SQL string"}`, nil
}

func fakeVerifyRefute(_ context.Context, _ string, _ string) (string, error) {
	return `{"verdict":"refuted","reason":"parameterized elsewhere"}`, nil
}

func TestEnumerateSkipsVendorAndExts(t *testing.T) {
	dir := writeRepo(t)
	files, err := Enumerate(dir, EnumerateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 { // db.go + safe.go, node_modules skipped
		names := []string{}
		for _, f := range files {
			names = append(names, f.Path)
		}
		t.Fatalf("expected 2 files, got %d: %v", len(files), names)
	}
}

func TestReviewDetectsAndConfirms(t *testing.T) {
	dir := writeRepo(t)
	res, err := Review(context.Background(), dir, Options{Detect: fakeDetect, Verify: fakeVerifyConfirm})
	if err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != 2 {
		t.Fatalf("files scanned = %d, want 2", res.FilesScanned)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(res.Findings))
	}
	f := res.Findings[0]
	if f.File != "db.go" || f.VulnClass != "sqli" || f.CWE != "CWE-89" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.Status != "confirmed" || res.Confirmed != 1 {
		t.Fatalf("finding should be confirmed by the verification model: %+v (confirmed=%d)", f, res.Confirmed)
	}
}

func TestReviewRefutesFalsePositive(t *testing.T) {
	dir := writeRepo(t)
	res, _ := Review(context.Background(), dir, Options{Detect: fakeDetect, Verify: fakeVerifyRefute})
	if len(res.Findings) != 1 || res.Findings[0].Status != "refuted" || res.Refuted != 1 {
		t.Fatalf("verification should refute: %+v", res)
	}
}

func TestReviewWithoutVerifyStaysUnverified(t *testing.T) {
	dir := writeRepo(t)
	res, _ := Review(context.Background(), dir, Options{Detect: fakeDetect})
	if len(res.Findings) != 1 || res.Findings[0].Status != "unverified" {
		t.Fatalf("without a verify model, findings stay unverified: %+v", res)
	}
}

func TestReviewRequiresDetect(t *testing.T) {
	if _, err := Review(context.Background(), t.TempDir(), Options{}); err == nil {
		t.Fatal("Review must require a detection model")
	}
}

func TestExtractJSON(t *testing.T) {
	if got := extractJSONArray("prefix [{\"a\":1}] suffix"); got != `[{"a":1}]` {
		t.Fatalf("array extract = %q", got)
	}
	if got := extractJSONObject("```json {\"v\":\"x\"} ```"); got != `{"v":"x"}` {
		t.Fatalf("object extract = %q", got)
	}
}
