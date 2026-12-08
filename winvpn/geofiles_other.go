//go:build !windows

package winvpn

import (
	"fmt"
	"os"
)

func checkLocalGeoDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink folder %q", dir)
	}
	return nil
}

func openGeoFileNoFollow(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink %q", path)
	}
	return os.Open(path)
}
