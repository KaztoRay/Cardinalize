package codereview

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Completer runs one grounded completion (system + user → text). The caller builds it
// from a model spec (e.g. llm.CompleteSpec with the operator-selected detection or
// verification model). Injectable so the reviewer unit-tests without an LLM.
type Completer func(ctx context.Context, system, user string) (string, error)

// CodeFinding is one source-code vulnerability: proposed by the detection model and
// graded by the verification model.
type CodeFinding struct {
	File         string `json:"file"`
	Line         int    `json:"line"`
	VulnClass    string `json:"vuln_class"`
	CWE          string `json:"cwe,omitempty"`
	Severity     string `json:"severity"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	Snippet      string `json:"snippet,omitempty"`
	Status       string `json:"status"` // confirmed | refuted | uncertain | unverified
	VerifierNote string `json:"verifier_note,omitempty"`
}

// ReviewResult is the aggregate outcome of a code review.
type ReviewResult struct {
	Source       string        `json:"source"`
	FilesScanned int           `json:"files_scanned"`
	Findings     []CodeFinding `json:"findings"`
	Confirmed    int           `json:"confirmed"`
	Refuted      int           `json:"refuted"`
	Uncertain    int           `json:"uncertain"`
	Elapsed      time.Duration `json:"-"`
	Errors       []string      `json:"errors,omitempty"`
}

// Options tunes a review.
type Options struct {
	Detect       Completer
	Verify       Completer // nil → findings stay "unverified"
	Concurrency  int       // 0 → 4
	Enumerate    EnumerateOptions
	CloneTimeout time.Duration
}

const detectionSystem = "You are a senior application-security auditor reviewing source code for an " +
	"authorized engagement. Find REAL, exploitable security vulnerabilities in the file given. Focus on: " +
	"injection (SQL/command/LDAP), XSS, SSRF, path traversal, insecure deserialization, auth/authz flaws, " +
	"hardcoded secrets, weak crypto, unsafe file ops, SSTI, and memory-safety issues. Ignore style and " +
	"non-security nits. Do NOT invent issues — only report what the code actually shows. " +
	"Respond with ONLY a JSON array (no prose) of objects: " +
	`{"line":<int>,"vuln_class":"<slug>","cwe":"CWE-###","severity":"critical|high|medium|low","title":"...","description":"why it is exploitable","snippet":"the vulnerable line(s)"}. ` +
	"Empty array [] if the file has no security vulnerabilities."

const verificationSystem = "You are an adversarial security reviewer verifying another model's vulnerability " +
	"claim against the actual source code. Decide if the claim is a REAL, exploitable vulnerability (confirmed) " +
	"or a false positive (refuted); use 'uncertain' only if the surrounding code needed to decide is not shown. " +
	"Ground every judgment in the code — do not assume facts not present. " +
	`Respond with ONLY a JSON object: {"verdict":"confirmed|refuted|uncertain","reason":"grounded justification citing the code"}.`

// Review acquires the source, runs the detection model per file and the verification
// model per candidate, and returns the aggregated result.
func Review(ctx context.Context, src string, opts Options) (ReviewResult, error) {
	if opts.Detect == nil {
		return ReviewResult{}, fmt.Errorf("detection model(Completer) is required")
	}
	start := time.Now()
	res := ReviewResult{Source: src}

	dir, cleanup, err := Acquire(ctx, src, opts.CloneTimeout)
	if err != nil {
		return res, err
	}
	defer cleanup()

	files, err := Enumerate(dir, opts.Enumerate)
	if err != nil {
		return res, err
	}
	res.FilesScanned = len(files)

	conc := opts.Concurrency
	if conc <= 0 {
		conc = 4
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, f := range files {
		wg.Add(1)
		sem <- struct{}{}
		go func(file SourceFile) {
			defer wg.Done()
			defer func() { <-sem }()
			cands, derr := detectFile(ctx, file, opts.Detect)
			if derr != nil {
				mu.Lock()
				res.Errors = append(res.Errors, file.Path+": "+derr.Error())
				mu.Unlock()
				return
			}
			for i := range cands {
				cands[i].File = file.Path
				cands[i].Status = "unverified"
				if opts.Verify != nil {
					status, note := verifyFinding(ctx, cands[i], file.Content, opts.Verify)
					cands[i].Status = status
					cands[i].VerifierNote = note
				}
			}
			if len(cands) > 0 {
				mu.Lock()
				res.Findings = append(res.Findings, cands...)
				mu.Unlock()
			}
		}(f)
	}
	wg.Wait()

	for _, f := range res.Findings {
		switch f.Status {
		case "confirmed":
			res.Confirmed++
		case "refuted":
			res.Refuted++
		case "uncertain":
			res.Uncertain++
		}
	}
	res.Elapsed = time.Since(start)
	return res, nil
}

func detectFile(ctx context.Context, f SourceFile, detect Completer) ([]CodeFinding, error) {
	user := "FILE: " + f.Path + "\n\n```\n" + truncate(f.Content, 24000) + "\n```"
	out, err := detect(ctx, detectionSystem, user)
	if err != nil {
		return nil, err
	}
	var findings []CodeFinding
	if err := json.Unmarshal([]byte(extractJSONArray(out)), &findings); err != nil {
		return nil, nil // a non-JSON / unparseable detection is treated as "no findings"
	}
	return findings, nil
}

func verifyFinding(ctx context.Context, f CodeFinding, fileContent string, verify Completer) (string, string) {
	user := fmt.Sprintf("CLAIM:\n- file: %s\n- line: %d\n- class: %s %s\n- title: %s\n- description: %s\n\nSOURCE:\n```\n%s\n```",
		f.File, f.Line, f.VulnClass, f.CWE, f.Title, f.Description, truncate(fileContent, 24000))
	out, err := verify(ctx, verificationSystem, user)
	if err != nil {
		return "unverified", "검증 모델 오류: " + err.Error()
	}
	var v struct {
		Verdict string `json:"verdict"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(extractJSONObject(out)), &v); err != nil {
		return "uncertain", "검증 응답을 해석하지 못했습니다"
	}
	switch strings.ToLower(strings.TrimSpace(v.Verdict)) {
	case "confirmed":
		return "confirmed", v.Reason
	case "refuted":
		return "refuted", v.Reason
	default:
		return "uncertain", v.Reason
	}
}

// --- tolerant JSON extraction from an LLM response ---

func extractJSONArray(s string) string {
	start := strings.IndexByte(s, '[')
	end := strings.LastIndexByte(s, ']')
	if start < 0 || end <= start {
		return "[]"
	}
	return s[start : end+1]
}

func extractJSONObject(s string) string {
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end <= start {
		return "{}"
	}
	return s[start : end+1]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n/* …truncated… */"
}
