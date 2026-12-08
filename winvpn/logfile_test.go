package winvpn

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// The log of the service has no console to go to, so it is a file; a file that
// only grows would fill the disk, so it is cut at a size and the last piece is
// kept beside it.
func TestRotatingFileRollsAtTheLimitAndKeepsOnePiece(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	f, err := newRotatingFile(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	for _, fill := range []string{"a", "b", "c"} {
		line := strings.Repeat(fill, 60)
		if n, err := f.Write([]byte(line)); err != nil || n != 60 {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if got := readFile(t, path); got != strings.Repeat("c", 60) {
		t.Errorf("current log = %q", got)
	}
	if got := readFile(t, path+".1"); got != strings.Repeat("b", 60) {
		t.Errorf("rolled log = %q, want the one before the current", got)
	}
	if _, err := os.Stat(path + ".2"); err == nil {
		t.Error("a second rolled file exists: only one piece is kept")
	}
}

func TestRotatingFileAppendsToWhatIsThere(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	if err := os.WriteFile(path, []byte("before\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := newRotatingFile(path, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("after\n"))
	_ = f.Close()
	if got := readFile(t, path); got != "before\nafter\n" {
		t.Errorf("log = %q", got)
	}
}

func TestRotatingFileIsSafeForConcurrentWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	f, err := newRotatingFile(path, 200)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				_, _ = f.Write([]byte("one line of the log\n"))
			}
		}()
	}
	wg.Wait()
	if info, err := os.Stat(path); err != nil || info.Size() > 200 {
		t.Errorf("current log: %v, %v; want at most 200 bytes", info, err)
	}
}

func TestPathsAreUnderOneRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Slipstream")
	p := pathsUnder(root)
	if p.Root != root || p.Assets != filepath.Join(root, "assets") || p.Logs != filepath.Join(root, "logs") {
		t.Errorf("paths = %+v", p)
	}
}

func TestRotatingFileRecoversAfterFailedRotate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.log")
	f, err := newRotatingFile(path, 20)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if _, err := f.Write([]byte("123456789012345\n")); err != nil {
		t.Fatal(err)
	}
	// Block rotation temporarily by putting a non-empty directory at path+".1"
	// and making the log file unwritable after closing.
	blocker := path + ".1"
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocker, "hold"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Trigger failed rotate (Rename onto non-empty dir fails).
	if _, err := f.Write([]byte("trigger rotation failure\n")); err == nil {
		t.Fatal("Write succeeded despite blocked rotation target")
	}
	// Remove blocker; subsequent writes must recover cleanly instead of
	// staying stuck on os.ErrClosed.
	_ = os.RemoveAll(blocker)
	if _, err := f.Write([]byte("recovered\n")); err != nil {
		t.Fatalf("Write after rotation failure did not recover: %v", err)
	}
}
