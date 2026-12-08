package winvpn

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func closeAll(files map[string]*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}

func TestOpenGeoFilesTakesOnlyTheKnownNames(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "geosite.dat", "site")
	writeFile(t, dir, "geoip.dat", "ip")
	writeFile(t, dir, "categories.json", "{}")
	writeFile(t, dir, "evil.exe", "MZ")

	files, err := openGeoFiles(dir)
	if err != nil {
		t.Fatalf("openGeoFiles: %v", err)
	}
	defer closeAll(files)
	if len(files) != 2 || files["geosite.dat"] == nil || files["geoip.dat"] == nil {
		t.Errorf("opened %v, want exactly geosite.dat and geoip.dat", files)
	}
}

func TestOpenGeoFilesAcceptsOneOfTheTwo(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "geoip.dat", "ip")
	files, err := openGeoFiles(dir)
	if err != nil {
		t.Fatalf("openGeoFiles: %v", err)
	}
	defer closeAll(files)
	if len(files) != 1 {
		t.Errorf("opened %v", files)
	}
}

func TestOpenGeoFilesRefusesWhatIsNotAGeoFolder(t *testing.T) {
	t.Run("relative path", func(t *testing.T) {
		if _, err := openGeoFiles("geo"); err == nil {
			t.Error("a relative path was accepted: the service would resolve it against its own folder")
		}
	})
	t.Run("nothing there", func(t *testing.T) {
		if _, err := openGeoFiles(t.TempDir()); err == nil {
			t.Error("a folder with no geo files was accepted")
		}
	})
	t.Run("empty file", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, "geosite.dat", "")
		if files, err := openGeoFiles(dir); err == nil {
			closeAll(files)
			t.Error("an empty file was accepted")
		}
	})
	t.Run("a folder in place of a file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "geosite.dat"), 0o700); err != nil {
			t.Fatal(err)
		}
		if files, err := openGeoFiles(dir); err == nil {
			closeAll(files)
			t.Error("a folder was accepted as a file")
		}
	})
	t.Run("too large", func(t *testing.T) {
		old := maxGeoFileSize
		maxGeoFileSize = 4
		t.Cleanup(func() { maxGeoFileSize = old })
		dir := t.TempDir()
		writeFile(t, dir, "geosite.dat", "12345")
		if files, err := openGeoFiles(dir); err == nil {
			closeAll(files)
			t.Error("a file over the limit was accepted")
		}
	})
	t.Run("one bad file spoils the lot", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, "geosite.dat", "site")
		writeFile(t, dir, "geoip.dat", "")
		if files, err := openGeoFiles(dir); err == nil {
			closeAll(files)
			t.Error("a good file next to an empty one was accepted: the pair must match")
		}
	})
}

func TestInstallGeoFilesCopiesAndReplaces(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	writeFile(t, src, "geosite.dat", "new site")
	writeFile(t, src, "geoip.dat", "new ip")
	writeFile(t, dst, "geosite.dat", "old site")

	files, err := openGeoFiles(src)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(files)

	names, err := installGeoFiles(dst, files)
	if err != nil {
		t.Fatalf("installGeoFiles: %v", err)
	}
	if strings.Join(names, ",") != "geoip.dat,geosite.dat" {
		t.Errorf("names = %v, want them sorted", names)
	}
	for name, want := range map[string]string{"geosite.dat": "new site", "geoip.dat": "new ip"} {
		got, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	entries, _ := os.ReadDir(dst)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("leftover temporary file %s", e.Name())
		}
	}
}

// A copy that cannot finish must not leave half a file where xray will read it.
func TestInstallGeoFilesKeepsTheOldFileWhenTheCopyFails(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	writeFile(t, src, "geosite.dat", "new site")
	writeFile(t, dst, "geosite.dat", "old site")
	files, err := openGeoFiles(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		_ = f.Close() // reading from a closed file fails in the middle of the copy
	}
	if _, err := installGeoFiles(dst, files); err == nil {
		t.Fatal("installGeoFiles succeeded with unreadable sources")
	}
	got, _ := os.ReadFile(filepath.Join(dst, "geosite.dat"))
	if string(got) != "old site" {
		t.Errorf("the old file was replaced by %q", got)
	}
}

func TestOpenGeoFilesRefusesUNCAndSymlinks(t *testing.T) {
	for _, unc := range []string{`\\attacker\share\geo`, `//attacker/share/geo`, `\\?\UNC\attacker\share`} {
		if files, err := openGeoFiles(unc); err == nil {
			closeAll(files)
			t.Errorf("openGeoFiles(%q) succeeded, want rejection of UNC/network path", unc)
		}
	}

	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "secret.dat")
		if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "geosite.dat")); err != nil {
			t.Fatal(err)
		}
		if files, err := openGeoFiles(dir); err == nil {
			closeAll(files)
			t.Error("openGeoFiles followed a symlink to a geo file")
		}
	}
}

func TestInstallGeoFilesConcurrentNoRace(t *testing.T) {
	dst := t.TempDir()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			src := t.TempDir()
			writeFile(t, src, "geosite.dat", strings.Repeat("s", 10+id))
			writeFile(t, src, "geoip.dat", strings.Repeat("i", 10+id))
			files, err := openGeoFiles(src)
			if err != nil {
				errs <- err
				return
			}
			defer closeAll(files)
			if _, err := installGeoFiles(dst, files); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent installGeoFiles error: %v", err)
	}
}

func TestInstallGeoFilesRollsBackOnSecondRenameFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory-in-place rename failure behavior is Unix-specific")
	}
	src, dst := t.TempDir(), t.TempDir()
	writeFile(t, src, "geoip.dat", "new ip")
	writeFile(t, src, "geosite.dat", "new site")
	writeFile(t, dst, "geoip.dat", "old ip")
	// Make renaming onto geosite.dat fail by putting a non-empty directory there.
	blocker := filepath.Join(dst, "geosite.dat")
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, blocker, "keep", "x")

	files, err := openGeoFiles(src)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(files)

	if _, err := installGeoFiles(dst, files); err == nil {
		t.Fatal("installGeoFiles succeeded despite blocked second target")
	}
	got, err := os.ReadFile(filepath.Join(dst, "geoip.dat"))
	if err != nil || string(got) != "old ip" {
		t.Errorf("geoip.dat after rollback = %q (%v), want \"old ip\"", got, err)
	}
}
