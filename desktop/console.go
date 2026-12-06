package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	slipcore "slipstream-core/core"
)

const usageText = `usage: slipstream-service <command> [flags]

commands:
  run-console   run the core in this window until Ctrl+C
                  -mode    sysproxy (default) or tun
                  -config  path of the xray config (JSON), required
                  -assets  folder of geosite.dat and geoip.dat, if the config needs them

Windows only:
  serve         run the service in this window until Ctrl+C, as an ordinary user,
                to try it out without installing it
                  -pipe    name of the pipe (default SlipstreamCore)
                  -data    folder for the service's files (default %ProgramData%\Slipstream)
                  -verbose log who connects where and why a connection fails (to find out why a tunnel is silent)
  ctl           send one request to a running service and print the answer
                  ctl [-pipe name] [-timeout 5s] <method> [params-json | @file]
                  methods: status start stop query_traffic query_memory measure_delay import_geo subscribe
  install       register the service (as administrator); the program must be under Program Files
                  -dev     allow any folder, on your own PC
  uninstall     stop and remove the service (as administrator); releases the kill switch guard
  release       emergency way out when the service cannot start and the traffic stays blocked
                (as administrator): remove the persistent kill switch guard and the kept session
                  -data    folder for the files of the service (default %ProgramData%\Slipstream)
  run-service   what the service manager starts; not for people
`

// run is the whole program: main only hands it the real streams and a channel
// that closes when the user asks to stop (Ctrl+C). It returns the exit code:
// 0 for a clean run, 1 when something failed, 2 for a wrong command line.
func run(args []string, stdout, stderr io.Writer, stop <-chan struct{}) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "run-console":
		return runConsole(args[1:], stdout, stderr, stop)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	default:
		if code, handled := platformCommand(args, stdout, stderr, stop); handled {
			return code
		}
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

// consoleLog prints the log lines of the core, xray's included, to a stream.
type consoleLog struct{ w io.Writer }

func (l consoleLog) OnLog(level, message, source string) {
	fmt.Fprintf(l.w, "[%s] %s: %s\n", level, source, message)
}

// runConsole starts a session in this process and keeps it until stop closes.
// The address of the proxy goes to stdout, one line "listening on host:port",
// so that a script can read it; everything else goes to stderr.
func runConsole(args []string, stdout, stderr io.Writer, stop <-chan struct{}) int {
	fs := flag.NewFlagSet("run-console", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usageText) }
	mode := fs.String("mode", "sysproxy", "sysproxy or tun")
	configPath := fs.String("config", "", "path of the xray config")
	assets := fs.String("assets", "", "folder of geosite.dat and geoip.dat")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if *mode != "sysproxy" && *mode != "tun" {
		fmt.Fprintf(stderr, "unknown mode %q: want sysproxy or tun\n", *mode)
		return 2
	}
	if *configPath == "" {
		fmt.Fprintf(stderr, "-config is required\n\n%s", usageText)
		return 2
	}
	if *mode == "tun" {
		fmt.Fprintln(stderr, "tun mode is not implemented yet")
		return 1
	}

	config, err := os.ReadFile(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "cannot read the config: %v\n", err)
		return 1
	}

	slipcore.SetLogHandler(consoleLog{w: stderr})
	defer slipcore.SetLogHandler(nil)
	fmt.Fprintf(stderr, "slipstream-core %s, xray %s\n", slipcore.BuildCommit(), slipcore.XrayVersion())

	addr, err := slipcore.StartProxy(string(config), *assets)
	if err != nil {
		fmt.Fprintf(stderr, "start failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "listening on %s\n", addr)

	<-stop

	if err := slipcore.Stop(); err != nil {
		fmt.Fprintf(stderr, "stop: %v\n", err)
		return 1
	}
	fmt.Fprintln(stderr, "stopped")
	return 0
}
