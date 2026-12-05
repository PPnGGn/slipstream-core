//go:build windows

package winvpn

import (
	"context"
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

// DialPipe connects to the pipe of the service, waiting up to timeout for it. The
// client allows the service to take its identity (impersonation level): the
// import of the geo bases needs it. go-winio's own default is the anonymous
// level, which forbids it.
func DialPipe(name string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return winio.DialPipeAccessImpLevel(ctx, PipePath(name), windows.GENERIC_READ|windows.GENERIC_WRITE, winio.PipeImpLevelImpersonation)
}
