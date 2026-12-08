//go:build windows

package winvpn

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// ServiceName is the name of the service in the service manager: what
// `sc.exe start SlipstreamCore` takes.
const ServiceName = "SlipstreamCore"

const serviceDescription = "Runs the Slipstream VPN core with the rights it needs for the tunnel, so that the app does not ask for administrator rights at every connection."

// serviceHandler is what the service manager talks to. Execute runs for as long
// as the service does: it starts the App, reports "running", and waits for the
// manager's request to stop (or the shutdown of the PC).
type serviceHandler struct{ opts Options }

func (h serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	app, err := Start(h.opts)
	if err != nil {
		// No log yet: leave the reason where an administrator will look. Not
		// into a folder that is someone else's: as SYSTEM we do not write
		// where another account can point us.
		if self, accountErr := currentAccount(); accountErr == nil && whyUntrusted(h.opts.Paths.Root, self) == "" {
			_ = os.WriteFile(filepath.Join(h.opts.Paths.Root, "start-error.txt"), []byte(err.Error()+"\r\n"), 0o600)
		}
		return false, 1
	}
	defer func() { _ = app.Close() }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for req := range requests {
		switch req.Cmd {
		case svc.Interrogate:
			status <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			_ = app.Close()
			return false, 0
		}
	}
	return false, 0
}

// RunService hands the process to the service manager. It returns when the
// service has stopped. It only works in a process the manager started.
func RunService(opts Options) error {
	return svc.Run(ServiceName, serviceHandler{opts: opts})
}

// checkInstallPath refuses a program that an ordinary user could replace. The
// service runs the file as SYSTEM, so whoever can change the file can run what
// they like with the rights of the system. Program Files is writable by
// administrators only. dev allows any place, for trying things out on one's own
// PC.
func checkInstallPath(exe string, dev bool) error {
	if dev {
		return nil
	}
	clean := strings.ToLower(filepath.Clean(exe))
	for _, env := range []string{"ProgramFiles", "ProgramW6432"} {
		base := os.Getenv(env)
		if base == "" {
			continue
		}
		if strings.HasPrefix(clean, strings.ToLower(filepath.Clean(base))+`\`) {
			return nil
		}
	}
	return fmt.Errorf("%s is not under Program Files: a user could replace it, and the service runs it as SYSTEM (use -dev to allow it on your own PC)", exe)
}

// Install registers the service: started with the PC (a little after it, so
// the network is up), restarted by the manager if it dies. It does not start it.
func Install(exe string, dev bool) error {
	exe, err := filepath.Abs(exe)
	if err != nil {
		return err
	}
	if err := checkInstallPath(exe, dev); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager (run as administrator): %w", err)
	}
	defer m.Disconnect()

	if s, err := m.OpenService(ServiceName); err == nil {
		_ = s.Close()
		return fmt.Errorf("the service %s is installed already: uninstall it first", ServiceName)
	}
	s, err := m.CreateService(ServiceName, exe, mgr.Config{
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		DisplayName:      "Slipstream VPN Core",
		Description:      serviceDescription,
	}, "run-service")
	if err != nil {
		return fmt.Errorf("create the service: %w", err)
	}
	defer s.Close()

	// After a crash: start again after 5 s, 10 s and then 30 s; the count of
	// failures is forgotten after a day without one.
	err = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 24*60*60)
	if err != nil {
		_ = s.Delete()
		return fmt.Errorf("set the recovery actions: %w", err)
	}
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	return nil
}

// Uninstall stops the service if it runs and removes it.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager (run as administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("the service %s is not installed: %w", ServiceName, err)
	}
	defer s.Close()

	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop the service: %w", err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if st, err := s.Query(); err == nil && st.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	// The guard and the kept session of a service that did not stop cleanly
	// would outlive the service, and the traffic would stay blocked with nothing
	// left to restore it. An uninstall is the user saying no.
	releaseErr := ReleaseKillSwitch(DefaultPaths())
	if err := s.Delete(); err != nil {
		return err
	}
	if releaseErr != nil {
		return fmt.Errorf("the service is removed, but the kill switch guard could not be: run `release` as administrator (%w)", releaseErr)
	}
	return nil
}
