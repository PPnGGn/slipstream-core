//go:build windows

package winvpn

import "golang.org/x/sys/windows"

// HardenDLLSearch narrows the places Windows looks in for a DLL that the
// program loads (wintun.dll, and whatever the system loads on its behalf) to the
// system folder and the folder of the program. By default the search also takes
// the current directory and the folders of PATH, and a DLL a user put there would
// be loaded into a process that runs as SYSTEM. Call it first thing in main,
// before anything is loaded.
func HardenDLLSearch() error {
	if err := windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32 | windows.LOAD_LIBRARY_SEARCH_APPLICATION_DIR); err != nil {
		// Best-effort fallback: remove CWD from the legacy DLL search order,
		// while still returning the primary error so service startup can fail closed.
		_ = windows.SetDllDirectory("")
		return err
	}
	return nil
}
