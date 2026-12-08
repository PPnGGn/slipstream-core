//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"

	slipcore "slipstream-core/core"
	"slipstream-core/winvpn"
)

// dllSearchErr records any failure of HardenDLLSearch during startup so
// cmdRunService can fail closed before serving as SYSTEM.
var dllSearchErr error

// platformInit runs first in main. The way DLLs are searched for is narrowed
// before anything can be loaded by the search it replaces.
func platformInit() {
	if err := winvpn.HardenDLLSearch(); err != nil {
		dllSearchErr = err
		fmt.Fprintf(os.Stderr, "could not narrow the DLL search path: %v\n", err)
	}
}

// platformCommand runs the Windows-only commands. handled is false for a name
// that is not one of them.
func platformCommand(args []string, stdout, stderr io.Writer, stop <-chan struct{}) (code int, handled bool) {
	switch args[0] {
	case "serve":
		return cmdServe(args[1:], stdout, stderr, stop), true
	case "run-service":
		return cmdRunService(stderr), true
	case "install":
		return cmdInstall(args[1:], stdout, stderr), true
	case "uninstall":
		return cmdUninstall(stdout, stderr), true
	case "release":
		return cmdRelease(args[1:], stdout, stderr), true
	case "ctl":
		return cmdCtl(args[1:], stdout, stderr, stop), true
	}
	return 0, false
}

// cmdServe runs the whole service in this window, as the user who started it.
// Its folders are left as they are (no access rules), so that no administrator
// rights are needed: for trying the service and the app without installing it.
func cmdServe(args []string, stdout, stderr io.Writer, stop <-chan struct{}) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usageText) }
	pipe := fs.String("pipe", winvpn.DefaultPipeName, "name of the pipe")
	data := fs.String("data", "", "folder for the files of the service")
	verbose := fs.Bool("verbose", false, "log who connects where, and why a connection fails")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *verbose {
		// For finding out why a tunnel carries nothing: xray writes its access
		// log and the reasons of failed connections, which a release keeps out of
		// the log (they name the sites the user visits). Only for as long as this
		// service runs.
		slipcore.SetVerboseLogs(true)
		defer slipcore.SetVerboseLogs(false)
	}
	opts := winvpn.Options{Paths: winvpn.DefaultPaths(), PipeName: *pipe}
	if *data != "" {
		opts.Paths = winvpn.PathsUnder(*data)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()

	err := winvpn.Run(ctx, opts, func(path string) { fmt.Fprintf(stdout, "serving on %s\n", path) })
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	return 0
}

// cmdRunService is what the service manager starts. Run by a person it has no
// manager to talk to, which is not an error worth a cryptic message.
func cmdRunService(stderr io.Writer) int {
	if isService, err := svc.IsWindowsService(); err != nil || !isService {
		fmt.Fprintln(stderr, "run-service is started by the service manager; to run the service in a window use: serve")
		return 2
	}
	if dllSearchErr != nil {
		fmt.Fprintf(stderr, "run-service: refusing to start with unhardened DLL search path: %v\n", dllSearchErr)
		return 1
	}
	if err := winvpn.RunService(winvpn.ServiceOptions()); err != nil {
		fmt.Fprintf(stderr, "run-service: %v\n", err)
		return 1
	}
	return 0
}

func cmdInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dev := fs.Bool("dev", false, "allow a folder outside Program Files")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "install: %v\n", err)
		return 1
	}
	if err := winvpn.Install(exe, *dev); err != nil {
		fmt.Fprintf(stderr, "install: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "installed %s; start it with: sc.exe start %s\n", winvpn.ServiceName, winvpn.ServiceName)
	return 0
}

func cmdUninstall(stdout, stderr io.Writer) int {
	if err := winvpn.Uninstall(); err != nil {
		fmt.Fprintf(stderr, "uninstall: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "removed %s\n", winvpn.ServiceName)
	return 0
}

// cmdRelease is the emergency way out of the persistent kill switch guard: for a
// PC whose service cannot start and whose traffic stays blocked. It needs
// administrator rights.
func cmdRelease(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usageText) }
	data := fs.String("data", "", "folder for the files of the service (default %ProgramData%\\Slipstream)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	paths := winvpn.DefaultPaths()
	if *data != "" {
		paths = winvpn.PathsUnder(*data)
	}
	if err := winvpn.ReleaseKillSwitch(paths); err != nil {
		fmt.Fprintf(stderr, "release: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "the kill switch guard and the kept session are gone")
	return 0
}

// cmdCtl sends one request to a running service and prints the answer, one JSON
// line. It is the app's side of the pipe for a person at a console. The params
// are JSON, or @path of a file that holds it (a config does not fit a command
// line). Exit code 1 means the service answered with an error, or did not answer.
func cmdCtl(args []string, stdout, stderr io.Writer, stop <-chan struct{}) int {
	fs := flag.NewFlagSet("ctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usageText) }
	pipe := fs.String("pipe", winvpn.DefaultPipeName, "name of the pipe")
	timeout := fs.Duration("timeout", 5*time.Second, "how long to wait for the pipe")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprint(stderr, "ctl needs a method\n\n"+usageText)
		return 2
	}
	method, params := rest[0], "{}"
	if len(rest) > 1 {
		params = rest[1]
	}
	if path, ok := strings.CutPrefix(params, "@"); ok {
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(stderr, "cannot read the params: %v\n", err)
			return 2
		}
		params = string(raw)
	}
	if !json.Valid([]byte(params)) {
		fmt.Fprintln(stderr, "the params are not valid JSON")
		return 2
	}

	var (
		conn interface {
			io.ReadWriteCloser
		}
		err error
	)
	if method == "import_geo" {
		conn, err = winvpn.DialPipeForGeoImport(*pipe, *timeout)
	} else {
		conn, err = winvpn.DialPipe(*pipe, *timeout)
	}
	if err != nil {
		fmt.Fprintf(stderr, "cannot reach the service on %s (is it running?): %v\n", winvpn.PipePath(*pipe), err)
		return 1
	}
	defer conn.Close()

	request, _ := json.Marshal(map[string]any{"id": 1, "method": method, "params": json.RawMessage(params)})
	if _, err := conn.Write(append(request, '\n')); err != nil {
		fmt.Fprintf(stderr, "send: %v\n", err)
		return 1
	}

	reader := bufio.NewReaderSize(conn, 1<<20)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		fmt.Fprintf(stderr, "no answer: %v\n", err)
		return 1
	}
	stdout.Write(line)
	var answer struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(line, &answer) == nil && len(answer.Error) > 0 {
		return 1
	}

	if method == "subscribe" { // the events, until Ctrl+C or the service goes
		go func() {
			<-stop
			conn.Close()
		}()
		for {
			line, err := reader.ReadBytes('\n')
			if err != nil {
				return 0
			}
			stdout.Write(line)
		}
	}
	return 0
}
