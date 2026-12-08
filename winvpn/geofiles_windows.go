//go:build windows

package winvpn

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// checkLocalGeoDir refuses remote/network drives and reparse points so a
// malicious import_geo path cannot trigger SMB/NetNTLM authentication or
// redirect the read through a junction.
func checkLocalGeoDir(dir string) error {
	vol := filepath.VolumeName(dir)
	if len(vol) == 2 && vol[1] == ':' {
		rootPtr, err := windows.UTF16PtrFromString(vol + `\`)
		if err != nil {
			return fmt.Errorf("invalid drive %q: %w", vol, err)
		}
		switch windows.GetDriveType(rootPtr) {
		case windows.DRIVE_REMOTE, windows.DRIVE_NO_ROOT_DIR:
			return fmt.Errorf("refusing non-local drive %q for geo import", vol)
		}
	}
	dirPtr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return fmt.Errorf("invalid folder %q: %w", dir, err)
	}
	attrs, err := windows.GetFileAttributes(dirPtr)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", dir, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("refusing reparse point folder %q", dir)
	}
	return nil
}

// openGeoFileNoFollow opens path without following reparse points (symlinks /
// junctions / mount points) so the file checked is the exact file read.
func openGeoFileNoFollow(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, fs.ErrNotExist
		}
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing reparse point %q", path)
	}
	return os.NewFile(uintptr(h), path), nil
}
