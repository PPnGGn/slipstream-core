//go:build windows

package winvpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// DefaultPipeName is the name of the pipe the app talks to the service through.
const DefaultPipeName = "SlipstreamCore"

// pipeSDDL says who may open the pipe: the system (SY) and the administrators
// (BA) with every right, and the user who sits at the PC (IU, "interactive") with
// read and write, 0x12019b, which is what a client needs and no more. The one
// right left out is the one to make a new instance of the pipe (the same bit as
// "append data"): with it any user could start a pipe of the same name, and
// the app would talk to that one instead of the service. Connections from other
// computers are refused by the pipe itself (go-winio sets that for every pipe).
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)"

// pipeSecurity is pipeSDDL plus, when the process does not run as the system
// account, a rule for the account it does run as. The listener makes a new
// instance of the pipe for every client it accepts, and that is the one right
// pipeSDDL withholds from everyone but SY and BA. The installed service is
// SYSTEM and has it; a service run by hand for trying things out (the "serve"
// command) runs as an ordinary user, who would otherwise lock itself out of its
// own pipe.
func pipeSecurity() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	sid := user.User.Sid
	if sid.IsWellKnown(windows.WinLocalSystemSid) {
		return pipeSDDL, nil
	}
	return pipeSDDL + "(A;;GA;;;" + sid.String() + ")", nil
}

// PipePath turns a short name into the path of a pipe, \\.\pipe\name. A name
// that is a path already is kept.
func PipePath(name string) string {
	if strings.HasPrefix(name, `\\`) {
		return name
	}
	return `\\.\pipe\` + name
}

// ListenPipe opens the pipe of the service. The first instance is created so
// that it fails if a pipe of this name exists: a program that got there first
// cannot be silently replaced, or silently be talking to the app in our place.
func ListenPipe(name string) (net.Listener, error) {
	sddl, err := pipeSecurity()
	if err != nil {
		return nil, err
	}
	return winio.ListenPipe(PipePath(name), &winio.PipeConfig{
		SecurityDescriptor: sddl,
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
}

// verifyPipeOwner checks who owns the server end of a connected pipe before
// the client sends a single byte. On Windows, ImpersonateNamedPipeClient fails
// until the server reads data from the client, so checking owner SID here
// defeats pipe squatting before either credentials or impersonation can be
// abused. When strictService is true, only LocalSystem or Administrators are
// trusted; otherwise the current user is also accepted (for dev `serve` and
// unit tests).
func verifyPipeOwner(conn net.Conn, strictService bool) error {
	pipe, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("pipe connection exposes no handle to verify server owner")
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(pipe.Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read pipe owner: %w", err)
	}
	if sd == nil {
		return errors.New("pipe has no security descriptor")
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("read pipe owner SID: %w", err)
	}
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return nil
	}
	if !strictService {
		if self, err := currentAccount(); err == nil && self != nil && owner.Equals(self) {
			return nil
		}
	}
	return fmt.Errorf("refusing untrusted pipe owned by %s", owner.String())
}

func dialPipeWith(name string, timeout time.Duration, impLevel winio.PipeImpLevel, strictService bool) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := winio.DialPipeAccessImpLevel(ctx, PipePath(name), windows.GENERIC_READ|windows.GENERIC_WRITE, impLevel)
	if err != nil {
		return nil, err
	}
	if err := verifyPipeOwner(conn, strictService); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// DialPipe connects to the pipe of the service at identification level (no
// impersonation) and verifies the pipe server owner before returning. Accepts
// LocalSystem, Administrators, or the current user (for local `serve` / tests).
func DialPipe(name string, timeout time.Duration) (net.Conn, error) {
	return dialPipeWith(name, timeout, winio.PipeImpLevelIdentification, false)
}

// DialPipeForGeoImport connects to the pipe at impersonation level so the
// service can open the user's geo files with the client's rights, after
// verifying the pipe owner before any bytes are written.
func DialPipeForGeoImport(name string, timeout time.Duration) (net.Conn, error) {
	return dialPipeWith(name, timeout, winio.PipeImpLevelImpersonation, false)
}

// DialServicePipe connects to an installed Windows service pipe at
// identification level, refusing any pipe not owned by LocalSystem or
// Administrators.
func DialServicePipe(name string, timeout time.Duration) (net.Conn, error) {
	return dialPipeWith(name, timeout, winio.PipeImpLevelIdentification, true)
}

// DialServicePipeForGeoImport connects to an installed Windows service pipe at
// impersonation level for import_geo, refusing any pipe not owned by
// LocalSystem or Administrators.
func DialServicePipeForGeoImport(name string, timeout time.Duration) (net.Conn, error) {
	return dialPipeWith(name, timeout, winio.PipeImpLevelImpersonation, true)
}

// The id WTSGetActiveConsoleSessionId returns when nobody is signed in at the
// console.
const noConsoleSession = 0xFFFFFFFF

// consoleUserOnly refuses a connection that does not come from the session at
// the console, the one the person sitting at the PC sees. The pipe lets in
// every account that is logged on interactively, and on a PC that allows more
// than one session at a time (fast user switching, a remote one) that is more
// than the person whose traffic goes through the tunnel: another one could
// start a tunnel of their own server or stop this one without a trace. The
// process of the client is asked, not the account: the service is SYSTEM and
// the app is the user, and the session is what tells who is behind it.
//
// An installed service turns it on (Options.ConsoleUserOnly); a service run by
// hand for trying things out does not, so that the person trying them out may
// be in any session.
func consoleUserOnly(conn net.Conn) error {
	pipe, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("the connection cannot say which process is on the other side")
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(pipe.Fd()), &pid); err != nil {
		return fmt.Errorf("find the process of the client: %w", err)
	}
	var session uint32
	if err := windows.ProcessIdToSessionId(pid, &session); err != nil {
		return fmt.Errorf("find the session of the client: %w", err)
	}
	console := windows.WTSGetActiveConsoleSessionId()
	if console == noConsoleSession {
		return errors.New("nobody is signed in at the console")
	}
	if session != console {
		return fmt.Errorf("the client runs in session %d while the person at the console is in session %d", session, console)
	}
	return nil
}
