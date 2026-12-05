package winvpn

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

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
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("the folder %q is not an absolute path", dir)
	}
	files := map[string]*os.File{}
	fail := func(err error) (map[string]*os.File, error) {
		for _, f := range files {
			_ = f.Close()
		}
		return nil, err
	}

	for _, name := range geoFileNames {
		f, err := os.Open(filepath.Join(dir, name))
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
// and returns their names, sorted. Every file is written to a temporary name
// first and only then moved over the old one, all of them together at the end,
// so a copy that fails half way leaves the folder as it was.
func installGeoFiles(dstDir string, files map[string]*os.File) ([]string, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	var temps []string
	cleanup := func() {
		for _, t := range temps {
			_ = os.Remove(t)
		}
	}

	for _, name := range names {
		tmp := filepath.Join(dstDir, name+".tmp")
		temps = append(temps, tmp)
		if err := copyTo(tmp, files[name]); err != nil {
			cleanup()
			return nil, fmt.Errorf("copy %s: %w", name, err)
		}
	}
	for i, name := range names {
		if err := os.Rename(temps[i], filepath.Join(dstDir, name)); err != nil {
			cleanup()
			return nil, fmt.Errorf("replace %s: %w", name, err)
		}
	}
	return names, nil
}

// copyTo writes src to a new file at path and makes sure it is on the disk. It
// reads at most one byte more than the limit, so a file that grew since it was
// checked cannot fill the disk.
func copyTo(path string, src io.Reader) error {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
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
	}
	return err
}
