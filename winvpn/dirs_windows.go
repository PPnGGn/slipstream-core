//go:build windows

package winvpn

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Who may do what in the folders of the service, as security descriptors (SDDL):
// "A" allows, "OICI" passes the rule down to files and folders inside, "FA" is
// full access, "FRFX" read and run, and the letters at the end say to whom:
// SY the system account, BA the administrators, BU every user. "P" cuts the
// folder off from the rules of the folder above it.
//
// The geo bases are read by the service only, but the app may read them too, so
// users get read access. Nobody but the service and the administrators may
// write: a file that a user can change in the folder xray reads from would let
// the user steer a process that runs as SYSTEM. The log may name servers, so it
// is for the service and the administrators only.
const (
	sddlShared  = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"
	sddlPrivate = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

// EnsureDirs creates the folders of the service. With harden the access rules
// above are put on them, which is what an installed service does; a service
// run by hand for trying things out (see the "serve" command) keeps the rules
// the folders get from where they are, so the user who runs it can still use them.
//
// Rules alone are not enough. Any user may make folders in ProgramData, and
// whoever made one stays its owner and can give themselves the rights back. So
// a hardened tree is only taken over if nothing in it belongs to anyone else
// and nothing in it leads elsewhere; otherwise it is renamed out of the way and
// a new one is made. A new folder gets its rules as it is created, so there is no
// moment in which somebody else could put something into it.
func EnsureDirs(p Paths, harden bool) error {
	dirs := []struct{ path, sddl string }{
		{p.Root, sddlShared},
		{p.Assets, sddlShared},
		{p.Logs, sddlPrivate},
	}
	if !harden {
		for _, d := range dirs {
			if err := os.MkdirAll(d.path, 0o755); err != nil {
				return fmt.Errorf("create %s: %w", d.path, err)
			}
		}
		return nil
	}

	self, err := currentAccount()
	if err != nil {
		return fmt.Errorf("ask which account the service runs as: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(p.Root), 0o755); err != nil {
		return fmt.Errorf("create the folder above %s: %w", p.Root, err)
	}
	note, err := putAsideUntrusted(p.Root, self)
	if err != nil {
		return err
	}
	for _, d := range dirs {
		sddl := d.sddl
		// A service is SYSTEM, which the rules name. Run as anyone else (the
		// tests), it must not shut itself out of its own folders.
		if !self.IsWellKnown(windows.WinLocalSystemSid) {
			sddl += "(A;OICI;FA;;;" + self.String() + ")"
		}
		if err := makeHardened(d.path, sddl, self); err != nil {
			return err
		}
	}
	if note != "" {
		_ = os.WriteFile(filepath.Join(p.Root, "moved-aside.txt"), []byte(note+"\r\n"), 0o600)
	}
	return nil
}

// makeHardened creates a folder with the rules of sddl, or puts them on the one
// that is there if it is the service's own.
func makeHardened(path, sddl string, self *windows.SID) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(name, sa)
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if why := whyUntrusted(path, self); why != "" {
		return fmt.Errorf("%s %s: not using it", path, why)
	}
	if err := applyDACL(path, sddl); err != nil {
		return fmt.Errorf("set the access rules of %s: %w", path, err)
	}
	return nil
}

func currentAccount() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

// ownerOf is a variable so that a test can play a second account.
var ownerOf = func(path string) (*windows.SID, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	if sd == nil {
		return nil, errors.New("nil security descriptor")
	}
	owner, _, err := sd.Owner()
	return owner, err
}

// whyUntrusted says why the file or folder at path cannot be the service's own:
// it leads to another place (a junction, a link), or its owner is neither the
// system, nor the administrators, nor the account the service runs as. "" means
// there is nothing against it. What cannot be looked at is not trusted.
func whyUntrusted(path string, self *windows.SID) string {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "cannot be read: " + err.Error()
	}
	attrs, err := windows.GetFileAttributes(name)
	if err != nil {
		return "cannot be read: " + err.Error()
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "leads to another place"
	}
	owner, err := ownerOf(path)
	if err != nil {
		return "has an owner that cannot be read: " + err.Error()
	}
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.Equals(self) {
		return ""
	}
	return "belongs to another account (" + owner.String() + ")"
}

// putAsideUntrusted renames the tree at root if anything in it, root itself
// included, cannot be trusted. It returns what it did, "" for nothing. Nothing is
// deleted: what was there stays for an administrator to look at.
func putAsideUntrusted(root string, self *windows.SID) (string, error) {
	if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	var found string
	_ = filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			found = path + " cannot be read: " + err.Error()
			return filepath.SkipAll
		}
		if why := whyUntrusted(path, self); why != "" {
			found = path + " " + why
			return filepath.SkipAll
		}
		return nil
	})
	if found == "" {
		return "", nil
	}
	aside := root + ".untrusted-" + time.Now().Format("20060102-150405.000")
	if err := os.Rename(root, aside); err != nil {
		return "", fmt.Errorf("%s, and it cannot be moved out of the way: %w", found, err)
	}
	return found + "; the folder was renamed to " + aside, nil
}

// applyDACL replaces the access rules of a folder with the ones sddl describes.
func applyDACL(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
