package engines

import (
	"os"
	"os/exec"
	"path/filepath"
)

// enginesDir is the root under which bundled engines are looked for
// (CARDINALIZE_ENGINES_DIR, default "engines").
func enginesDir() string {
	if v := os.Getenv("CARDINALIZE_ENGINES_DIR"); v != "" {
		return v
	}
	return "engines"
}

// binaryOnPath reports whether an executable is resolvable on PATH.
func binaryOnPath(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// engineDirPresent reports whether a subdirectory exists under the engines dir.
func engineDirPresent(subdir string) bool {
	info, err := os.Stat(filepath.Join(enginesDir(), subdir))
	return err == nil && info.IsDir()
}

// endpointEnv returns a non-empty env var value, or "".
func endpointEnv(name string) string { return os.Getenv(name) }
