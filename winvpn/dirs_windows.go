//go:build windows

package winvpn

import (
	"fmt"
	"os"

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
func EnsureDirs(p Paths, harden bool) error {
	dirs := []struct{ path, sddl string }{
		{p.Root, sddlShared},
		{p.Assets, sddlShared},
		{p.Logs, sddlPrivate},
	}
	// All folders first, rules after: a folder closed to its owner could not
	// get the folders inside it.
	for _, d := range dirs {
		if err := os.MkdirAll(d.path, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", d.path, err)
		}
	}
	if !harden {
		return nil
	}
	for _, d := range dirs {
		if err := applyDACL(d.path, d.sddl); err != nil {
			return fmt.Errorf("set the access rules of %s: %w", d.path, err)
		}
	}
	return nil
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
