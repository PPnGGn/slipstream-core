package winvpn

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Paths are the folders of the service. They are the service's own: the app
// never names one (a path from the app that the service, with its rights,
// opened or wrote would be a way for an ordinary user to do what only the
// system may).
type Paths struct {
	Root   string // everything below
	Assets string // geosite.dat and geoip.dat, read by xray
	Logs   string // the log of the service
}

// PathsUnder lays the folders out under root.
func PathsUnder(root string) Paths { return pathsUnder(root) }

func pathsUnder(root string) Paths {
	return Paths{Root: root, Assets: filepath.Join(root, "assets"), Logs: filepath.Join(root, "logs")}
}

// DefaultPaths are the folders of an installed service, under %ProgramData%.
func DefaultPaths() Paths {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return pathsUnder(filepath.Join(base, "Slipstream"))
}

// rotatingFile is a log file with a size limit. When the next write would take it
// past the limit, the file is moved to path+".1" (replacing the one before) and
// a new one is started: the disk holds the last piece and the one before, and no
// more. A service has no console, so this is where its words go.
type rotatingFile struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
	size int64
}

func newRotatingFile(path string, max int64) (*rotatingFile, error) {
	r := &rotatingFile{path: path, max: max}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

// open opens the file for appending and learns how big it already is.
func (r *rotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open log %s: %w", r.path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat log %s: %w", r.path, err)
	}
	r.f, r.size = f, info.Size()
	return nil
}

// Write implements io.Writer. One write is never split between two files.
func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	if r.size > 0 && r.size+int64(len(p)) > r.max {
		if err := r.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

// rotate moves the current file aside and starts a new one. The file is closed
// first: Windows does not rename a file that is open. If reopening fails, r.f
// stays nil so a subsequent Write retries open() instead of failing forever on
// os.ErrClosed.
func (r *rotatingFile) rotate() error {
	if r.f != nil {
		_ = r.f.Close()
		r.f = nil
	}
	_ = os.Remove(r.path + ".1")
	if err := os.Rename(r.path, r.path+".1"); err != nil {
		_ = r.open() // keep logging into the old file rather than nowhere
		return fmt.Errorf("roll log %s: %w", r.path, err)
	}
	return r.open()
}

// Close closes the file.
func (r *rotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
