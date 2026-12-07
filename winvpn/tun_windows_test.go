//go:build windows

package winvpn

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// skipIfElevated keeps these tests from making a real adapter and real routes on
// the PC of whoever runs them as administrator. What a tunnel does on a PC is
// checked by hand (docs/windows.md), with the commands of that page.
func skipIfElevated(t *testing.T) {
	t.Helper()
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("running as administrator: this test would make a real adapter")
	}
}

// Without the rights to make an adapter the start fails, and everything it had
// done up to then is undone: the sockets of the core are not tied to an adapter
// any more and the resolver is the one of the system again. A PC that is left
// with half a tunnel is worse than one that has none.
func TestTunStartWithoutAdministratorRightsFailsAndLeavesNothing(t *testing.T) {
	skipIfElevated(t)
	defaultRoutesOrSkip(t)
	resolver := net.DefaultResolver

	b := newTunBackend().(*tunBackend)
	err := b.Start(testConfig, "", TunOptions{HijackDNS: true})
	if err == nil {
		_ = b.Stop()
		t.Fatal("a tunnel came up without administrator rights")
	}
	if !strings.Contains(err.Error(), "Wintun") {
		t.Errorf("error %q does not say what failed", err)
	}

	if b.eg != nil {
		t.Error("the backend thinks a tunnel is up")
	}
	if egressV4.Load() != 0 || egressV6.Load() != 0 {
		t.Error("the sockets of the core are still tied to an adapter")
	}
	if net.DefaultResolver != resolver {
		t.Error("the resolver of the core was left in place")
	}
	if err := b.Stop(); err != nil {
		t.Errorf("Stop after a failed start: %v", err)
	}
}

func TestTunStopWhenNothingRuns(t *testing.T) {
	skipIfElevated(t)
	if err := newTunBackend().Stop(); err != nil {
		t.Errorf("Stop with no tunnel: %v", err)
	}
}

// The same through the whole service: the app asks for a tunnel, the service
// cannot make one, the app is told why and the session is in the state "error",
// from which the next start is allowed.
func TestAppReportsATunnelThatCannotBeMade(t *testing.T) {
	skipIfElevated(t)
	defaultRoutesOrSkip(t)
	pipe := uniquePipe()
	app, err := Start(Options{Paths: pathsUnder(filepath.Join(t.TempDir(), "Slipstream")), PipeName: pipe})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	reply := rpc(t, pipe, "start", fmt.Sprintf(`{"mode":"tun","hijackDns":true,"configJson":%q}`, testConfig))
	if reply["error"] == nil || !strings.Contains(string(reply["error"]), `"start_failed"`) {
		t.Fatalf("start: reply %v, want a start_failed error", reply)
	}
	if st := rpc(t, pipe, "status", ""); !strings.Contains(string(st["result"]), `"state":"error"`) {
		t.Errorf("status = %s, want the state error", st["result"])
	}
}
