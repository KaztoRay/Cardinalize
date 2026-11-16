package engines

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// StrixRunResult is the raw output of one strix run (verbatim vulnerabilities list).
type StrixRunResult struct {
	RunName         string
	Target          string
	Vulnerabilities []map[string]any
	SARIF           map[string]any
	RunRecord       map[string]any
	StdoutTail      string
}

// StrixExecutor is the injectable strix backend an adapter depends on; the real
// StrixRunner implements it, tests substitute a stub.
type StrixExecutor interface {
	Available() bool
	HasLLM() bool
	Run(target, instruction, failOn string) (StrixRunResult, error)
}

const (
	strixRunsDirName = "strix_runs"
	strixVulnsFile   = "vulnerabilities.json"
	strixSarifFile   = "findings.sarif"
	strixRunRecord   = "run.json"
)

// StrixRunner runs the strix CLI (Apache-2.0) locally or over SSH and reads back its
// run artifacts. Grounded in usestrix/strix v1.7.1: `strix --target <t>
// --non-interactive`, writing strix_runs/<run>/{vulnerabilities.json,findings.sarif,
// run.json}. The adapter turns every reported vuln into an UNVERIFIED hypothesis.
type StrixRunner struct {
	SSH       string // user@host; empty = local subprocess
	SSHKey    string
	RemoteDir string
	StrixBin  string
	Timeout   time.Duration
}

// NewStrixRunner builds a runner from env (STRIX_SSH, STRIX_SSH_KEY, STRIX_SSH_DIR).
func NewStrixRunner() *StrixRunner {
	remote := os.Getenv("STRIX_SSH_DIR")
	if remote == "" {
		remote = "~/cardinalize-strix-runs"
	}
	return &StrixRunner{
		SSH:       os.Getenv("STRIX_SSH"),
		SSHKey:    os.Getenv("STRIX_SSH_KEY"),
		RemoteDir: remote,
		StrixBin:  "strix",
		Timeout:   time.Hour,
	}
}

// Available reports whether strix can be run (SSH set, or the binary on PATH).
func (r *StrixRunner) Available() bool {
	if r.SSH != "" {
		return true
	}
	return binaryOnPath(r.binName())
}

// HasLLM reports whether a model slug is configured (STRIX_LLM). For SSH the remote
// env is authoritative, verified at run time.
func (r *StrixRunner) HasLLM() bool {
	if r.SSH != "" {
		return true
	}
	return os.Getenv("STRIX_LLM") != ""
}

func (r *StrixRunner) binName() string {
	if r.StrixBin != "" {
		return r.StrixBin
	}
	return "strix"
}

// Run executes strix against target and returns the parsed artifacts.
func (r *StrixRunner) Run(target, instruction, failOn string) (StrixRunResult, error) {
	runName := "cardinalize-" + randHex(10)
	if r.SSH != "" {
		return r.runSSH(target, runName, instruction, failOn)
	}
	return r.runLocal(target, runName, instruction, failOn)
}

func (r *StrixRunner) strixArgs(target, instruction, failOn string) []string {
	args := []string{r.binName(), "--target", target, "--non-interactive"}
	if instruction != "" {
		args = append(args, "--instruction", instruction)
	}
	if failOn != "" {
		args = append(args, "--fail-on", failOn)
	}
	return args
}

func (r *StrixRunner) runLocal(target, runName, instruction, failOn string) (StrixRunResult, error) {
	workdir, err := os.MkdirTemp("", "cardinalize-strix-")
	if err != nil {
		return StrixRunResult{}, err
	}
	defer os.RemoveAll(workdir)

	ctx, cancel := context.WithTimeout(context.Background(), r.Timeout)
	defer cancel()
	args := r.strixArgs(target, instruction, failOn)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = workdir
	cmd.Env = os.Environ()
	out, _ := cmd.CombinedOutput() // strix exit code is severity-gated; ignore it

	runDir, err := singleRunDir(filepath.Join(workdir, strixRunsDirName))
	if err != nil {
		return StrixRunResult{}, err
	}
	res := StrixRunResult{
		RunName:    filepath.Base(runDir),
		Target:     target,
		StdoutTail: tail(string(out), 4000),
	}
	res.Vulnerabilities = loadJSONArray(filepath.Join(runDir, strixVulnsFile))
	res.SARIF = loadJSONObject(filepath.Join(runDir, strixSarifFile))
	res.RunRecord = loadJSONObject(filepath.Join(runDir, strixRunRecord))
	if res.RunName == "" {
		res.RunName = runName
	}
	return res, nil
}

func (r *StrixRunner) runSSH(target, runName, instruction, failOn string) (StrixRunResult, error) {
	rdir := r.RemoteDir + "/" + runName
	strixCmd := shellJoin(r.strixArgs(target, instruction, failOn))
	remote := fmt.Sprintf(
		"set -e; mkdir -p %[1]s; cd %[1]s; %[2]s > strix.stdout.log 2>&1 || true; "+
			"RD=$(ls -dt %[3]s/*/ 2>/dev/null | head -1); "+
			"echo '<<<VULNS>>>'; cat \"${RD}%[4]s\" 2>/dev/null || echo '[]'; "+
			"echo '<<<SARIF>>>'; cat \"${RD}%[5]s\" 2>/dev/null || echo 'null'; "+
			"echo '<<<RECORD>>>'; cat \"${RD}%[6]s\" 2>/dev/null || echo 'null'; "+
			"echo '<<<STDOUT>>>'; tail -c 4000 strix.stdout.log 2>/dev/null || true",
		shellQuote(rdir), strixCmd, strixRunsDirName, strixVulnsFile, strixSarifFile, strixRunRecord)

	ctx, cancel := context.WithTimeout(context.Background(), r.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.sshBase(remote)[0], r.sshBase(remote)[1:]...)
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return StrixRunResult{}, fmt.Errorf("strix ssh run failed: %w", err)
	}
	return parseSSHOutput(string(out), runName, target), nil
}

func (r *StrixRunner) sshBase(remoteScript string) []string {
	cmd := []string{"ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"}
	if r.SSHKey != "" {
		cmd = append(cmd, "-i", r.SSHKey)
	}
	cmd = append(cmd, r.SSH, remoteScript)
	return cmd
}

func parseSSHOutput(out, runName, target string) StrixRunResult {
	section := func(open, next string) string {
		start := strings.Index(out, open)
		if start < 0 {
			return ""
		}
		start += len(open)
		end := len(out)
		if next != "" {
			if e := strings.Index(out[start:], next); e >= 0 {
				end = start + e
			}
		}
		return strings.TrimSpace(out[start:end])
	}
	res := StrixRunResult{RunName: runName, Target: target}
	res.Vulnerabilities = parseJSONArray(section("<<<VULNS>>>", "<<<SARIF>>>"))
	res.SARIF = parseJSONObject(section("<<<SARIF>>>", "<<<RECORD>>>"))
	res.RunRecord = parseJSONObject(section("<<<RECORD>>>", "<<<STDOUT>>>"))
	res.StdoutTail = section("<<<STDOUT>>>", "")
	return res
}

// --- small helpers ---

func singleRunDir(base string) (string, error) {
	info, err := os.Stat(base)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("strix produced no %s/ under the working dir", strixRunsDirName)
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return "", err
	}
	type dirMod struct {
		path string
		mod  time.Time
	}
	var dirs []dirMod
	for _, e := range entries {
		if e.IsDir() {
			fi, err := e.Info()
			if err != nil {
				continue
			}
			dirs = append(dirs, dirMod{filepath.Join(base, e.Name()), fi.ModTime()})
		}
	}
	if len(dirs) == 0 {
		return "", fmt.Errorf("strix produced no run directory")
	}
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].mod.After(dirs[j].mod) })
	return dirs[0].path, nil
}

func loadJSONArray(path string) []map[string]any {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return parseJSONArray(string(b))
}

func loadJSONObject(path string) map[string]any {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return parseJSONObject(string(b))
}

func parseJSONArray(s string) []map[string]any {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var arr []map[string]any
	if err := json.Unmarshal([]byte(s), &arr); err != nil {
		return nil
	}
	return arr
}

func parseJSONObject(s string) map[string]any {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil
	}
	return m
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func randHex(n int) string {
	b := make([]byte, (n+1)/2)
	if _, err := rand.Read(b); err != nil {
		return hex.EncodeToString([]byte(time.Now().Format("150405")))[:n]
	}
	return hex.EncodeToString(b)[:n]
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func shellJoin(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = shellQuote(a)
	}
	return strings.Join(q, " ")
}
