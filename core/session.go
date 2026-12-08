package core

import (
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core/device"
)

// A session is one run of the VPN: xray, the tunnel stack on top of it and the
// helpers that go with them. StartFd and StartIO bring one up with a tunnel,
// StartProxy one without (desktop System Proxy), Stop takes any of them down;
// the platform packages call nothing else.
//
// The parts are started and stopped one after the other, and several
// goroutines may call in (the app's main thread and a system callback, the
// iOS start and stop handlers). So both operations hold sessionMu for their
// whole length: a Stop that arrives while Start is working waits for it and
// then stops what it started, instead of running between its steps and
// leaving a tunnel up over a stopped xray.
var (
	sessionMu      sync.Mutex
	sessionRunning bool          // a session is up; guarded by sessionMu
	sessionGen     atomic.Uint64 // incremented on every session start and stop
)

var errSessionRunning = errors.New("a session is already running")

// StartFd starts a session whose tunnel is the TUN descriptor fd (Android).
//
// StartFd owns fd from the call on, and the caller must not close it, whatever
// the result: on success the tunnel closes it when Stop runs, on failure
// StartFd closes it. A failed start leaves nothing running.
//
// httpSocket, if not empty, is the path of a Unix socket (in the app's private
// directory) where an HTTP proxy for the app's own requests listens, see
// ActiveHTTPProxy. With "" nothing listens at all.
func StartFd(configJson string, fd int, assetDir string, httpSocket string) error {
	handedOver := false // startTun owns the descriptor from its call on
	err := startSession(configJson, assetDir, httpSocket, 0, func() error {
		handedOver = true
		return startTun(fd)
	})
	if err != nil && !handedOver {
		closeTunFd(fd)
	}
	return err
}

// StartDevice starts a session whose tunnel is dev, a packet device the platform
// made itself (Windows: a Wintun adapter). The device must already carry the
// addresses and DNS of the session; the routes may follow once StartDevice has
// returned. StartDevice owns dev from the call on, whatever the result: it
// closes it when the start fails or is refused, and Stop closes it. A failed
// start leaves nothing running.
func StartDevice(configJson string, dev device.Device, assetDir string) error {
	handedOver := false // startTunDevice owns the device from its call on
	err := startSession(configJson, assetDir, "", 0, func() error {
		handedOver = true
		return startTunDevice(dev)
	})
	if err != nil && !handedOver {
		dev.Close()
	}
	return err
}

// StartIO starts a session whose tunnel reads and writes packets through rw
// (iOS). A failed start leaves nothing running. The extension lives under a
// memory limit, so an idle UDP session is let go after iosUDPTimeout instead of
// the general minute, unless SetUDPTimeout says otherwise.
func StartIO(configJson string, rw io.ReadWriter, assetDir string) error {
	return startSession(configJson, assetDir, "", iosUDPTimeout, func() error {
		return startTunIO(rw)
	})
}

// proxyPortAttempts is how many ports StartProxy tries before it gives up.
const proxyPortAttempts = 3

// pickProxyPort asks the system for a free port on loopback. A variable only so
// that tests can hand out ports of their own.
var pickProxyPort = func() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("pick a proxy port: %w", err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// StartProxy starts a session with no tunnel (Windows, System Proxy): xray with
// one inbound on a free port of 127.0.0.1 that speaks HTTP and SOCKS5 on the
// same port. The programs of the system are pointed at it by the system's proxy
// setting. It returns the address, "127.0.0.1:port". A failed start leaves
// nothing running.
//
// Nothing protects this port: the system proxy has no password, so every program
// on the PC can use it, and the port is drawn anew for every session.
//
// The port is found by opening one and closing it, so another program may have
// taken it by the time xray binds it. Only that failure is tried again, with
// another port; a config that cannot work fails at once.
func StartProxy(configJson, assetDir string) (listenAddr string, err error) {
	for range proxyPortAttempts {
		port, perr := pickProxyPort()
		if perr != nil {
			return "", perr
		}
		err = startSessionWith(configJson, assetDir, proxyParams{mixedPort: port}, 0, func() error { return nil })
		if err == nil {
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
		}
		if !errors.Is(err, errXrayStart) {
			return "", err
		}
	}
	return "", err
}

// Stop ends the session, if one runs. It is safe to call at any time and any
// number of times, and it stops every part even if one of them fails; the
// first error comes back.
func Stop() (err error) {
	sessionMu.Lock()
	defer sessionMu.Unlock()
	defer func() { sessionRunning = false }()

	return stopParts()
}

// startSession brings the parts up in order. udpDefault is the idle time of a
// UDP session on this platform, 0 for the general default; it is in place when
// the tunnel starts and is dropped again by stopParts.
func startSession(configJson, assetDir, httpSocket string, udpDefault time.Duration, startTun func() error) error {
	params, err := newProxyParams(httpSocket)
	if err != nil {
		return err
	}
	return startSessionWith(configJson, assetDir, params, udpDefault, startTun)
}

// startSessionWith is startSession with the parameters of the session already
// made, for a start that lets something else listen than the HTTP socket.
func startSessionWith(configJson, assetDir string, params proxyParams, udpDefault time.Duration, startTun func() error) (err error) {
	sessionMu.Lock()
	defer sessionMu.Unlock()

	if sessionRunning {
		return errSessionRunning
	}

	xrayUp := false
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("start: panic recovered: %v", r)
		}
		if err != nil && xrayUp {
			_ = stopParts() // xray must not run for a tunnel that never came up
		}
		sessionRunning = err == nil
	}()

	if err = startXrayWith(configJson, assetDir, params); err != nil {
		return err
	}
	xrayUp = true
	sessionGen.Add(1)
	if udpDefault == iosUDPTimeout {
		// On iOS's 50 MB Jetsam ceiling, collect the transient JSON/protobuf
		// garbage from config decoding before gVisor allocates its stack.
		runtime.GC()
	}
	udpSessionDefault.Store(int64(udpDefault))
	if err = startTun(); err != nil {
		return err
	}
	// Both platforms: the process lives under a memory limit, and a stopped
	// session's memory should not wait for the next GC to go back to the OS.
	StartMemoryReturn()
	return nil
}

// stopParts stops everything a session can have started: tunnel first (so
// traffic stops immediately without waiting on an in-flight FreeOSMemory),
// xray second, and memory-return loop last. A panic in one step is turned
// into the error of that step; the rest still run.
func stopParts() (err error) {
	sessionGen.Add(1)
	for _, stop := range []func() error{
		func() error { stopTun(); return nil },
		func() error { stopTunIO(); return nil },
		func() error { udpSessionDefault.Store(0); return nil },
		stopXray,
		func() error { StopMemoryReturn(); return nil },
	} {
		if e := runStop(stop); e != nil && err == nil {
			err = e
		}
	}
	return err
}

func runStop(stop func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("stop: panic recovered: %v", r)
		}
	}()
	return stop()
}
