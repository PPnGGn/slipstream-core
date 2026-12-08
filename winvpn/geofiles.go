package winvpn

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// geoInstallMu serializes installation into the service assets folder so
// concurrent import_geo requests never interleave or mix old/new pairs.
var geoInstallMu sync.Mutex

// geoFileNames are the only files the service takes from the app. xray reads
// the two .dat files; anything else in the folder (the app keeps a categories
// list there too) is of no use to it and is left alone.
var geoFileNames = []string{"geosite.dat", "geoip.dat"}

// maxGeoFileSize bounds what is copied. The full geosite.dat is some 70 MB, so
// this leaves room and still stops a file that is not one. A variable only so
// that a test can make it small.
var maxGeoFileSize int64 = 256 << 20

// openGeoFiles opens the geo files in dir, by name, and checks each: a plain
// file, not empty, not too large. It is the reading half of an import and runs
// with the rights of the app's user (see importer_windows.go), so a path the
// user cannot read is refused by the system, not by this code. The handles stay
// valid after the service goes back to its own rights.
//
// One of the two is enough (the other may simply not be there), but both that
// are there must be good: a good file next to a broken one is refused, so the
// pair in the service's folder never mixes old and new. The caller closes the
// files.
func openGeoFiles(dir string) (map[string]*os.File, error) {
	if strings.HasPrefix(dir, `\\`) || strings.HasPrefix(dir, `//`) {
		return nil, fmt.Errorf("the folder %q is a UNC or network path, which is not allowed", dir)
	}
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("the folder %q is not an absolute path", dir)
	}
	if err := checkLocalGeoDir(dir); err != nil {
		return nil, err
	}
	files := map[string]*os.File{}
	fail := func(err error) (map[string]*os.File, error) {
		for _, f := range files {
			_ = f.Close()
		}
		return nil, err
	}

	for _, name := range geoFileNames {
		f, err := openGeoFileNoFollow(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fail(fmt.Errorf("open %s: %w", name, err))
		}
		files[name] = f // closed by fail on any error below
		info, err := f.Stat()
		if err != nil {
			return fail(fmt.Errorf("stat %s: %w", name, err))
		}
		switch {
		case !info.Mode().IsRegular():
			return fail(fmt.Errorf("%s is not a file", name))
		case info.Size() == 0:
			return fail(fmt.Errorf("%s is empty", name))
		case info.Size() > maxGeoFileSize:
			return fail(fmt.Errorf("%s is %d bytes, more than the %d allowed", name, info.Size(), maxGeoFileSize))
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no %v in %s", geoFileNames, dir)
	}
	return files, nil
}

// installGeoFiles copies the opened files into dstDir, the service's own folder,
// and returns their names, sorted. Every file is written to a unique temporary
// file first and only then moved over the old one, with rollback of already
// replaced files if a later rename fails, so a failed copy never mixes old and
// new pairs.
func installGeoFiles(dstDir string, files map[string]*os.File) ([]string, error) {
	geoInstallMu.Lock()
	defer geoInstallMu.Unlock()

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	temps := make([]string, 0, len(names))
	cleanupTemps := func() {
		for _, t := range temps {
			_ = os.Remove(t)
		}
	}

	for _, name := range names {
		tmp, err := copyToTemp(dstDir, name, files[name])
		if err != nil {
			cleanupTemps()
			return nil, fmt.Errorf("copy %s: %w", name, err)
		}
		temps = append(temps, tmp)
	}

	// Keep backups of existing targets so we can restore them if a later
	// rename fails (e.g. second target locked or blocked).
	type replaced struct {
		dst    string
		backup string
	}
	var done []replaced
	rollback := func() {
		for i := len(done) - 1; i >= 0; i-- {
			r := done[i]
			if r.backup != "" {
				_ = os.Rename(r.backup, r.dst)
			} else {
				_ = os.Remove(r.dst)
			}
		}
		cleanupTemps()
	}

	for i, name := range names {
		dst := filepath.Join(dstDir, name)
		var backup string
		if fi, err := os.Lstat(dst); err == nil && fi.Mode().IsRegular() {
			if bf, err := os.CreateTemp(dstDir, "."+name+".bak-*.tmp"); err == nil {
				backup = bf.Name()
				_ = bf.Close()
				_ = os.Remove(backup)
				if err := os.Rename(dst, backup); err != nil {
					backup = ""
				}
			}
		}
		if err := os.Rename(temps[i], dst); err != nil {
			if backup != "" {
				_ = os.Rename(backup, dst)
			}
			rollback()
			return nil, fmt.Errorf("replace %s: %w", name, err)
		}
		done = append(done, replaced{dst: dst, backup: backup})
	}
	for _, r := range done {
		if r.backup != "" {
			_ = os.Remove(r.backup)
		}
	}
	return names, nil
}

// copyToTemp writes src to a unique temporary file in dstDir and syncs it to
// disk. It reads at most one byte more than the limit, so a file that grew
// since it was checked cannot fill the disk.
func copyToTemp(dstDir, name string, src io.Reader) (string, error) {
	out, err := os.CreateTemp(dstDir, "."+name+".*.tmp")
	if err != nil {
		return "", err
	}
	path := out.Name()
	if err := out.Chmod(0o600); err != nil {
		_ = out.Close()
		_ = os.Remove(path)
		return "", err
	}
	n, err := io.Copy(out, io.LimitReader(src, maxGeoFileSize+1))
	if err == nil && n > maxGeoFileSize {
		err = fmt.Errorf("more than %d bytes", maxGeoFileSize)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}
