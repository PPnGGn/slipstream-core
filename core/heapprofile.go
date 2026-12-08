package core

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sync"
)

// dumpMu serializes diagnostic file writes so two concurrent requests for the
// same path never interleave or race on temp replacement.
var dumpMu sync.Mutex

// dumpFileName maps the name from the dump command to a file name:
// ("heap", "", ".pprof") → heap.pprof, ("heap", "before", ".pprof") →
// heap-before.pprof. The name comes from an adb broadcast, so only ASCII
// letters, digits, '-' and '_' pass — nothing that could point outside the
// directory.
func dumpFileName(kind, name, ext string) (string, error) {
	if name == "" {
		return kind + ext, nil
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_'
		if !ok {
			return "", fmt.Errorf("dump name %q: only letters, digits, - and _", name)
		}
	}
	return kind + "-" + name + ext, nil
}

// writeDump creates dir/<kind>[-name]<ext> with owner-only permissions (0600)
// via a sibling temp file + atomic rename, refusing to replace a symlink at
// the target path. Atomic temp+rename also guarantees that a pre-existing file
// with looser permissions is replaced with a 0600 file and that a failed write
// leaves no truncated dump behind.
func writeDump(dir, kind, name, ext string, write func(io.Writer) error) (string, error) {
	file, err := dumpFileName(kind, name, ext)
	if err != nil {
		return "", err
	}
	dumpMu.Lock()
	defer dumpMu.Unlock()

	path := filepath.Join(dir, file)
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("dump %q: refusing to overwrite symlink", path)
	}
	tmp, err := os.CreateTemp(dir, "."+kind+"-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return "", err
	}
	if err := write(tmp); err != nil {
		cleanup()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("dump %q: refusing to overwrite symlink", path)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return path, nil
}

// WriteHeapProfile writes the heap profile into dir and returns the file's
// path; read it with `go tool pprof -top`. Runs a GC first: the profile shows
// the state as of the last finished GC, and under light load that can be
// minutes old. Debug builds only (RequireDebug).
func WriteHeapProfile(dir, name string) (string, error) {
	if err := RequireDebug(); err != nil {
		return "", err
	}
	return writeDump(dir, "heap", name, ".pprof", func(w io.Writer) error {
		runtime.GC()
		return pprof.WriteHeapProfile(w)
	})
}

// WriteGoroutineDump writes every goroutine's full stack — where it waits and
// the line that started it ("created by") — into dir as text and returns the
// file's path. Shows what a session leaves running after Stop. Debug builds
// only (RequireDebug).
func WriteGoroutineDump(dir, name string) (string, error) {
	if err := RequireDebug(); err != nil {
		return "", err
	}
	return writeDump(dir, "goroutines", name, ".txt", func(w io.Writer) error {
		return pprof.Lookup("goroutine").WriteTo(w, 2)
	})
}
