//go:build windows

package winvpn

import (
	"fmt"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The kept session holds the config of the provider, password included, so it is
// encrypted with the account the service runs as. DPAPI does it: the key is
// derived from the account of the caller, so a file an ordinary user can read
// (the root folder is readable by everyone) cannot be decrypted by that user.
// The system account (the installed service) can, and that is all that is
// needed: the service is the only one that restores the session.

// newSessionStore is the store of an installed or tried-out service.
func newSessionStore(paths Paths) SessionStore {
	return &fileSessionStore{
		path:      filepath.Join(paths.Root, "session.dat"),
		protect:   protectForAccount,
		unprotect: unprotectForAccount,
	}
}

func protectForAccount(plain []byte) ([]byte, error) {
	return dpapi(plain, true)
}

func unprotectForAccount(blob []byte) ([]byte, error) {
	return dpapi(blob, false)
}

// dpapi runs one CryptProtectData or CryptUnprotectData. The flags ask for no
// prompt: a service has no window to show one in, and must never wait on a
// person.
func dpapi(in []byte, protect bool) ([]byte, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("DPAPI: nothing to %s", map[bool]string{true: "encrypt", false: "decrypt"}[protect])
	}
	inBlob := windows.DataBlob{Size: uint32(len(in)), Data: &in[0]}
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&inBlob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		var name *uint16
		err = windows.CryptUnprotectData(&inBlob, &name, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
		if name != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(name)))
		}
	}
	runtime.KeepAlive(in)
	runtime.KeepAlive(&inBlob)
	if out.Data != nil {
		defer func() {
			if out.Size > 0 {
				clear(unsafe.Slice(out.Data, out.Size))
			}
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
		}()
	}
	if err != nil {
		return nil, err
	}
	if out.Size == 0 || out.Data == nil {
		return []byte{}, nil
	}
	// The buffer belongs to the system until LocalFree: copy before it goes.
	plain := make([]byte, out.Size)
	copy(plain, unsafe.Slice(out.Data, out.Size))
	return plain, nil
}
