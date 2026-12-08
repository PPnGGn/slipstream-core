//go:build windows

package winvpn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// clientImporter is the GeoImporter of the service. The app keeps the geo bases
// in a folder of the user, which the service (SYSTEM) could read whatever the
// user's rights are. If it did, an ordinary user could name any file on the
// PC, a copy of which the service would then put where the user can read it. So
// the files are opened as the user: the service takes the identity of the client
// of the pipe for the opening and nothing else (impersonation), and what the
// user may not read, the system refuses to open.
type clientImporter struct{ assets string }

// NewGeoImporter returns the importer that puts the files into the folder assets.
func NewGeoImporter(assets string) GeoImporter { return clientImporter{assets: assets} }

func (g clientImporter) Import(conn net.Conn, dir string) ([]string, error) {
	files, err := openAsClient(conn, dir)
	if err != nil {
		return nil, err
	}
	defer closeGeoFiles(files)
	// Back with its own rights: the service writes into its folder.
	return installGeoFiles(g.assets, files)
}

func closeGeoFiles(files map[string]*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}

// openAsClient opens the geo files of dir with the rights of the client that is
// on the other end of conn. The rights of the thread are changed, and a thread
// belongs to whichever goroutine the runtime puts on it, so the goroutine is
// tied to its thread for as long as the rights are borrowed: otherwise the next
// piece of work to run there would act as the user. The handles that come back
// stay valid with the service's own rights again.
func openAsClient(conn net.Conn, dir string) (map[string]*os.File, error) {
	h, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return nil, errors.New("this connection has no pipe handle to impersonate the client with")
	}

	runtime.LockOSThread()
	if r, _, err := procImpersonateNamedPipeClient.Call(h.Fd()); r == 0 {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("take the identity of the client: %w", err)
	}
	// Defer RevertToSelf so even a panic inside openGeoFiles cannot leave an
	// OS thread impersonating the client token.
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			// The thread still has the user's identity, and nothing that runs here
			// afterwards may. The thread stays tied to this goroutine (no unlock), and
			// the service ends: the service manager starts it again.
			os.Exit(1)
		}
		runtime.UnlockOSThread()
	}()
	return openGeoFiles(dir)
}
