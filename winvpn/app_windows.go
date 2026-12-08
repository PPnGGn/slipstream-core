//go:build windows

package winvpn

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	slipcore "slipstream-core/core"
)

// logFileMax is the size at which the log of the service is rolled over.
const logFileMax = 2 << 20

// Options say where the service keeps its files and what its pipe is called.
type Options struct {
	Paths    Paths
	PipeName string
	// Harden puts the access rules of an installed service on its folders. A
	// service run by hand leaves them alone, see EnsureDirs.
	Harden bool
	// ConsoleUserOnly lets only the session at the console control the service:
	// the pipe lets in every account logged on to the PC, and another one must
	// not be able to start or stop the tunnel of the person sitting at it. The
	// installed service turns it on; a service run by hand for trying things
	// out leaves it off, so that the person trying them out may be in any
	// session.
	ConsoleUserOnly bool
}

// ServiceOptions are the options of the installed service.
func ServiceOptions() Options {
	return Options{Paths: DefaultPaths(), PipeName: DefaultPipeName, Harden: true, ConsoleUserOnly: true}
}

// App is the service when it runs, whoever started it (the service manager, or
// somebody at a console): the controller, the server on the pipe, the log file.
type App struct {
	ctl    *Controller
	srv    *Server
	l      interface{ Close() error }
	logs   *rotatingFile
	served chan struct{}
	once   sync.Once
	err    error
}

// Start brings the service up: the folders, the log, the pipe, the server. It
// fails if the pipe is taken by another service, so there is never a second one
// answering the app.
func Start(opts Options) (*App, error) {
	if err := EnsureDirs(opts.Paths, opts.Harden); err != nil {
		return nil, err
	}
	logs, err := newRotatingFile(filepath.Join(opts.Paths.Logs, "service.log"), logFileMax)
	if err != nil {
		return nil, err
	}
	l, err := ListenPipe(opts.PipeName)
	if err != nil {
		_ = logs.Close()
		return nil, fmt.Errorf("listen on the pipe %s: %w", PipePath(opts.PipeName), err)
	}

	ctl := NewController(CoreEngine{}, newTunBackend(), opts.Paths.Assets, WithSessionStore(newSessionStore(opts.Paths)))
	slipcore.SetLogHandler(logFanout{w: logs, ctl: ctl})
	slipcore.SetTunnelHandler(ctl)

	a := &App{ctl: ctl, l: l, logs: logs, served: make(chan struct{})}
	xray, commit := ctl.Versions()
	fmt.Fprintf(logs, "%s service started, pipe %s, core %s, xray %s\n", time.Now().Format("2006-01-02 15:04:05.000"), PipePath(opts.PipeName), commit, xray)

	// A protected tunnel of the service that died is brought back before the
	// app can talk to us: the guard of the dead session holds the traffic while
	// this runs, so the gap does not leak.
	if restored, err := ctl.RestoreSession(); err != nil {
		fmt.Fprintf(logs, "%s the kept session cannot be restored: %v\n", time.Now().Format("2006-01-02 15:04:05.000"), err)
	} else if restored {
		fmt.Fprintf(logs, "%s the protected tunnel is back\n", time.Now().Format("2006-01-02 15:04:05.000"))
	}

	var serverOpts []ServerOption
	if opts.ConsoleUserOnly {
		serverOpts = append(serverOpts, WithAuthorizer(consoleUserOnly))
	}
	srv := NewServer(ctl, NewGeoImporter(opts.Paths.Assets), serverOpts...)
	a.srv = srv
	go func() {
		defer close(a.served)
		if err := srv.Serve(l); err != nil {
			fmt.Fprintf(logs, "%s the pipe stopped serving: %v\n", time.Now().Format("2006-01-02 15:04:05.000"), err)
		}
	}()
	return a, nil
}

// Close takes the service down: no more connections, the session stopped (and
// with it the adapter, the routes and the rules, if there were any), the log
// closed. Safe to call more than once.
func (a *App) Close() error {
	a.once.Do(func() {
		_ = a.l.Close()
		select {
		case <-a.served:
		case <-time.After(5 * time.Second):
		}
		if a.srv != nil {
			a.srv.Close()
		}
		a.err = a.ctl.Close()
		slipcore.SetLogHandler(nil)
		slipcore.SetTunnelHandler(nil)
		fmt.Fprintf(a.logs, "%s service stopped\n", time.Now().Format("2006-01-02 15:04:05.000"))
		_ = a.logs.Close()
	})
	return a.err
}

// Run is the service at a console: it starts, calls ready, and runs until ctx
// is cancelled (Ctrl+C).
func Run(ctx context.Context, opts Options, ready func(pipe string)) error {
	app, err := Start(opts)
	if err != nil {
		return err
	}
	if ready != nil {
		ready(PipePath(opts.PipeName))
	}
	<-ctx.Done()
	return app.Close()
}
