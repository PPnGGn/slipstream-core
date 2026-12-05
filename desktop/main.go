// Command desktop is the entry point of the desktop build (Windows first) of
// the same core used by ../android and ../ios. It builds slipstream-service.exe.
//
// For now it is a console tool: `run-console` starts a session in this process
// and keeps it until Ctrl+C (see console.go). The Windows service, the pipe the
// app talks to and the TUN mode come in the next steps.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	// Ctrl+C closes the channel; run stops the session and returns.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(os.Args[1:], os.Stdout, os.Stderr, ctx.Done())
	cancel()
	os.Exit(code)
}
