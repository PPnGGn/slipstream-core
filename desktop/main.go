// Command desktop is the entry point of the desktop build (Windows first) of
// the same core used by ../android and ../ios. It builds slipstream-service.exe.
//
// `run-console` starts a session in this process and keeps it until Ctrl+C (see
// console.go). On Windows the same program is the service the app talks to over a
// pipe: `serve` runs it in a window, `install` registers it with the service
// manager, `ctl` sends it a request (see platform_windows.go).
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	platformInit() // first thing: before anything is loaded
	// Ctrl+C closes the channel; run stops the session and returns.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(os.Args[1:], os.Stdout, os.Stderr, ctx.Done())
	cancel()
	os.Exit(code)
}
