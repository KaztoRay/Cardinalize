// Package codereview is Cardinalize's source-code vulnerability review: given an
// open-source repository URL (cloned) or a local path (e.g. decompiled APK or firmware
// source), a DETECTION model proposes vulnerabilities grounded in the code and a
// separate VERIFICATION model adversarially confirms or refutes each — the same
// LLM-proposes / independently-verified split as the runtime validators, applied to
// static code. Detection and verification models are operator-selectable (the
// recommended split is Codex for detection, Claude for verification).
package codereview

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// SourceFile is one reviewed file (path relative to the review root + its content).
type SourceFile struct {
	Path    string
	Content string
}

// sourceExts are the file extensions worth reviewing for vulnerabilities.
var sourceExts = map[string]bool{
	".go": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".py": true,
	".java": true, ".kt": true, ".rb": true, ".php": true, ".c": true, ".h": true,
	".cc": true, ".cpp": true, ".cs": true, ".rs": true, ".swift": true, ".scala": true,
	".sol": true, ".m": true, ".mm": true, ".sh": true, ".pl": true, ".lua": true,
	".sql": true, ".vue": true, ".html": true,
}

// skipDirs are directories never descended into.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
	".next": true, "out": true, "target": true, "__pycache__": true, ".venv": true,
	"venv": true, "bin": true, "obj": true, "Pods": true, ".gradle": true,
}

// isGitURL reports whether src looks like a clonable repo URL rather than a local path.
func isGitURL(src string) bool {
	s := strings.TrimSpace(src)
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") ||
		strings.HasPrefix(s, "git@") || strings.HasPrefix(s, "ssh://") || strings.HasSuffix(s, ".git")
}

// Acquire resolves a source into a local directory to review. A URL is shallow-cloned
// into a fresh temp dir (the caller cleans up via the returned cleanup); a local path is
// used in place (cleanup is a no-op). cloneTimeout 0 → 5m.
func Acquire(ctx context.Context, src string, cloneTimeout time.Duration) (dir string, cleanup func(), err error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return "", func() {}, fmt.Errorf("빈 소스 경로")
	}
	if !isGitURL(src) {
		info, serr := os.Stat(src)
		if serr != nil || !info.IsDir() {
			return "", func() {}, fmt.Errorf("로컬 경로가 디렉터리가 아닙니다: %s", src)
		}
		return src, func() {}, nil
	}
	if cloneTimeout <= 0 {
		cloneTimeout = 5 * time.Minute
	}
	tmp, err := os.MkdirTemp("", "cardz-review-")
	if err != nil {
		return "", func() {}, err
	}
	cctx, cancel := context.WithTimeout(ctx, cloneTimeout)
	defer cancel()
	// Shallow, single-branch, no checkout of submodules — fast and bounded.
	cmd := exec.CommandContext(cctx, "git", "clone", "--depth", "1", "--single-branch", src, tmp)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=/bin/true")
	if out, cerr := cmd.CombinedOutput(); cerr != nil {
		os.RemoveAll(tmp)
		return "", func() {}, fmt.Errorf("git clone 실패: %v: %s", cerr, tail(string(out), 300))
	}
	return tmp, func() { os.RemoveAll(tmp) }, nil
}

// EnumerateOptions bounds the enumeration for cost/time.
type EnumerateOptions struct {
	MaxFiles    int   // 0 → 400
	MaxFileSize int64 // bytes, 0 → 256 KiB
}

// Enumerate walks dir and returns the reviewable source files (bounded).
func Enumerate(dir string, opts EnumerateOptions) ([]SourceFile, error) {
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = 400
	}
	maxSize := opts.MaxFileSize
	if maxSize <= 0 {
		maxSize = 256 * 1024
	}
	var files []SourceFile
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if len(files) >= maxFiles {
			return filepath.SkipAll
		}
		if !sourceExts[strings.ToLower(filepath.Ext(d.Name()))] {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > maxSize {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		files = append(files, SourceFile{Path: rel, Content: string(b)})
		return nil
	})
	return files, err
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
