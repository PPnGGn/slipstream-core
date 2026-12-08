package core

import (
	"fmt"
	t2score "github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"github.com/xjasonlyu/tun2socks/v2/core/option"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/proxy/reject"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const defaultMTU = 1500

// default buffer sizes for TCP endpoints
const (
	tcpBufferMin     = 4 << 10
	tcpBufferDefault = 256 << 10
	tcpBufferMax     = 1 << 20
)

// defaultUDPTimeout is how long an idle UDP session lives where memory is not
// scarce, as in tun2socks (Android).
const defaultUDPTimeout = 60 * time.Second

// iosUDPTimeout is the default in the Network Extension of iOS, which is killed
// at about 50 MB. A session that idles for a minute keeps its relay buffer, its
// goroutines and xray's records, and three browser pages in a row make the
// difference between a peak of 37 MB (60 s), 33 MB (30 s) and 28 MB (15 s) on
// an iPhone. The price is that a flow silent for longer than that restarts from
// another source port when it speaks again, which DNS does not notice and QUIC
// survives by starting over.
const iosUDPTimeout = 15 * time.Second

var (
	// udpOverride is a value set by hand (debug builds), 0 for none.
	udpOverride atomic.Int64
	// udpSessionDefault is the default of the running session, 0 for the
	// general one.
	udpSessionDefault atomic.Int64
)

// UDPTimeout is how long a UDP session of the tunnel may stay idle before it is
// closed: the value set by SetUDPTimeout if there is one, otherwise the default
// of the running session's platform.
func UDPTimeout() time.Duration {
	if d := udpOverride.Load(); d > 0 {
		return time.Duration(d)
	}
	if d := udpSessionDefault.Load(); d > 0 {
		return time.Duration(d)
	}
	return defaultUDPTimeout
}

// SetUDPTimeout sets the idle time after which a UDP session of the tunnel is
// closed, whatever the platform's default is; 0 takes the setting back. Every
// session holds a relay buffer while it lives, so the timeout bounds how much
// memory a burst of short flows keeps. It applies to sessions that start after
// the call and is kept across sessions.
func SetUDPTimeout(d time.Duration) error {
	if d < 0 {
		return fmt.Errorf("udp timeout %v: want >= 0", d)
	}
	udpOverride.Store(int64(d))
	tunnel.T().SetUDPTimeout(UDPTimeout())
	return nil
}

// tcpBufferOptions are the TCP buffer ranges of the iOS tunnel, which lives under
// the 50 MB of the extension. The Android tunnel keeps the stack's own defaults
// (4 KB / 1 MB / 4 MB) on purpose: with these ranges on the phone (2026-11-15,
// 3 x 8 parallel downloads of 16 MB through the tunnel) the speed was the same
// and the memory was higher, retained up to 50 MB against 34-37 MB. See
// next-releases.md, part 2, step 2.
func tcpBufferOptions() []option.Option {
	return []option.Option{
		option.WithTCPSendBufferSizeRange(tcpBufferMin, tcpBufferDefault, tcpBufferMax),
		option.WithTCPReceiveBufferSizeRange(tcpBufferMin, tcpBufferDefault, tcpBufferMax),
	}
}

// startStack builds the network stack on link and hands every connection it
// terminates to tun2socks' tunnel, which relays it through px: the bridge to
// xray (see xrayProxy).
//
// This is what tun2socks' engine package does after parsing its settings. The
// engine is not used because it ends the whole process (log.Fatalf) when
// anything fails, instead of returning an error.
func startStack(link stack.LinkEndpoint, px proxy.Proxy, opts ...option.Option) (*stack.Stack, error) {
	tunnel.T().SetProxy(px)
	tunnel.T().SetUDPTimeout(UDPTimeout())

	st, err := t2score.CreateStack(&t2score.Config{
		LinkEndpoint:     link,
		TransportHandler: transportHandler{tunnel: tunnel.T(), gen: sessionGen.Load()},
		Options:          opts,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create netstack: %w", err)
	}
	return st, nil
}

// --- the loss of the tunnel --------------------------------------------------

// TunnelHandler is told when a running session's tunnel dies under it: the
// device the packets come from stopped delivering them (a read on it failed),
// while nobody asked the core to stop. xray and the interface are still up
// then, and nothing in the app would notice: the traffic just stops. What to do
// about it (hold the traffic, alert, reconnect) is the app's decision; the core
// does not stop the session itself.
//
// OnTunnelLost is called once per tunnel, from a goroutine of the core that
// holds no lock, so the handler may call back into the core (Stop included).
type TunnelHandler interface {
	OnTunnelLost(reason string)
}

var (
	tunnelHandlerMu sync.Mutex
	tunnelHandler   TunnelHandler
)

// SetTunnelHandler sets the receiver of the loss of the tunnel; nil removes it.
// Safe at any time, also while a session runs.
func SetTunnelHandler(h TunnelHandler) {
	tunnelHandlerMu.Lock()
	tunnelHandler = h
	tunnelHandlerMu.Unlock()
}

func reportTunnelLost(reason string) {
	emitLog("warning", "tunnel lost: "+reason, "core")
	tunnelHandlerMu.Lock()
	h := tunnelHandler
	tunnelHandlerMu.Unlock()
	if h != nil {
		defer func() { _ = recover() }()
		h.OnTunnelLost(reason)
	}
}

// watchTunnel waits for the device of a tunnel to end its reads and reports a
// loss when the tunnel is still the active one by then. stopTun and stopTunIO
// make a tunnel inactive before they close its device, so the end that
// follows a stop, or a switch to another tunnel, is not a loss. Run it in a
// goroutine of its own.
func watchTunnel(wait func(), active func() bool, reason string) {
	wait()
	if active() {
		reportTunnelLost(reason)
	}
}

// DropTun pulls the device of the running tunnel out from under the session, as
// if the system had taken it away: the reads end and the loss is reported. The
// session is left as it is and still stops the usual way. For testing what the
// app does about a loss, so debug builds only (see RequireDebug).
func DropTun() error {
	if err := RequireDebug(); err != nil {
		return err
	}
	fdMu.Lock()
	active := fdActive
	fdMu.Unlock()
	if active == nil {
		return fmt.Errorf("drop tun: no tunnel is running")
	}
	active.closeDevice()
	return nil
}

// --- fd-based path (Android) -------------------------------------------------

type fdTunnel struct {
	device    device.Device
	stack     *stack.Stack
	closeOnce sync.Once
}

func (t *fdTunnel) closeDevice() {
	t.closeOnce.Do(func() {
		t.device.Close()
	})
}

// openTunDevice wraps the TUN descriptor fd in a packet device. Offset 0:
// Android's TUN descriptor carries bare IP packets. A variable only so that
// tests can replace it: on non-Linux systems tun2socks wraps the descriptor in
// an os.File that is also closed by its finalizer, after the device has closed
// the raw descriptor, which can close a descriptor some other code has opened
// since. Linux, the only system the fd path runs on, uses a plain endpoint.
var openTunDevice = func(fd int) (device.Device, error) {
	return fdbased.Open(strconv.Itoa(fd), defaultMTU, 0)
}

var (
	fdMu     sync.Mutex
	fdActive *fdTunnel
)

// closeTunFd closes a TUN descriptor that never reached startTun. The app
// detaches the descriptor from its ParcelFileDescriptor before handing it
// over, so from then on the core is the only one that can close it: if the
// core does not, the VPN interface stays up with nothing reading from it and
// the phone has no network until the process dies.
func closeTunFd(fd int) {
	_ = os.NewFile(uintptr(fd), "tun").Close()
}

// startTun starts tun2socks on the TUN descriptor fd and takes ownership of
// it: on success the device closes it when stopTun runs, and when startTun
// refuses to start, or fails, it closes it itself. It returns an error when a
// tunnel is already running, xray is not, or the stack cannot be built.
func startTun(fd int) error {
	fdMu.Lock()
	defer fdMu.Unlock()

	if fdActive != nil {
		closeTunFd(fd)
		return fmt.Errorf("tun2socks is already running")
	}
	px, ok := liveProxy()
	if !ok {
		closeTunFd(fd)
		return fmt.Errorf("start tun: xray is not running")
	}
	if fd < 0 {
		return fmt.Errorf("start tun: invalid descriptor %d", fd)
	}

	dev, err := openTunDevice(fd)
	if err != nil {
		closeTunFd(fd)
		return fmt.Errorf("failed to open the tun device: %w", err)
	}
	return attachDevice(dev, px) // closes the descriptor with the device on failure
}

// startTunDevice is startTun for a device the platform made itself (Windows: a
// Wintun adapter), not a descriptor. The core owns the device from the call on:
// it closes it when it refuses to start or fails, and stopTun closes it.
func startTunDevice(dev device.Device) error {
	fdMu.Lock()
	defer fdMu.Unlock()

	if fdActive != nil {
		dev.Close()
		return fmt.Errorf("tun2socks is already running")
	}
	px, ok := liveProxy()
	if !ok {
		dev.Close()
		return fmt.Errorf("start tun: xray is not running")
	}
	return attachDevice(dev, px)
}

// attachDevice builds the network stack on dev and makes it the running
// tunnel. The caller holds fdMu and has checked that no tunnel runs. When the
// stack cannot be built the device is closed.
func attachDevice(dev device.Device, px proxy.Proxy) error {
	attached := false
	defer func() {
		if !attached {
			dev.Close()
		}
	}()
	st, err := startStack(dev, px)
	if err != nil {
		return err
	}
	active := &fdTunnel{device: dev, stack: st}
	fdActive = active
	attached = true
	go watchTunnel(
		dev.Wait,
		func() bool {
			fdMu.Lock()
			defer fdMu.Unlock()
			return fdActive == active
		},
		"the TUN device stopped delivering packets",
	)

	InstallLogForwarding()

	return nil
}

// stopTun stops the tunnel startTun started, closing the TUN descriptor, and
// closes the connections still relayed through it. It is safe to call when
// none runs.
func stopTun() {
	fdMu.Lock()
	active := fdActive
	fdActive = nil
	fdMu.Unlock()

	if active != nil {
		active.closeDevice()
		active.stack.Close()
		// The app calls this on its main thread: a read that does not return
		// after the descriptor is closed must not hold it up.
		waitWithTimeout("stopTun", active.stack.Wait, 2*time.Second)
	}
	closeRelayedConns()
}

// closeRelayedConns drops the global tunnel's reference to the session's
// xrayProxy and closes every connection tun2socks still relays. Stopping the
// device and stack does not end them, and both tunnel.T().proxy and open
// relayed connections would keep the stopped xray instance — dispatcher,
// router, geo matchers (~35–60 MB on a geo config) — alive in the heap after
// Stop() and during the next Start()'s config build.
func closeRelayedConns() {
	tunnel.T().SetProxy(&reject.Reject{})
	for _, c := range statistic.DefaultManager.Snapshot().Connections {
		_ = c.Close()
	}
}

// --- io-based path (iOS) -----------------------------------------------------

type ioTunnel struct {
	endpoint *iosLinkEndpoint
	stack    *stack.Stack
}

var (
	ioMu     sync.Mutex
	ioActive *ioTunnel
)

func startTunIO(rw io.ReadWriter) error {
	ioMu.Lock()
	defer ioMu.Unlock()

	if ioActive != nil {
		return fmt.Errorf("tun2socks is already running")
	}

	px, ok := liveProxy()
	if !ok {
		return fmt.Errorf("start tun: xray is not running")
	}

	ep, err := newIOSLinkEndpoint(rw, defaultMTU)
	if err != nil {
		return fmt.Errorf("failed to create io endpoint: %w", err)
	}

	attached := false
	defer func() {
		if !attached {
			ep.Close()
		}
	}()

	st, err := startStack(ep, px, tcpBufferOptions()...)
	if err != nil {
		return err
	}

	active := &ioTunnel{endpoint: ep, stack: st}
	ioActive = active
	attached = true
	go watchTunnel(
		ep.Wait,
		func() bool {
			ioMu.Lock()
			defer ioMu.Unlock()
			return ioActive == active
		},
		"the packet source stopped delivering packets",
	)

	InstallLogForwarding()

	return nil
}

func stopTunIO() {
	ioMu.Lock()
	active := ioActive
	ioActive = nil
	ioMu.Unlock()

	if active == nil {
		return
	}

	active.stack.Close()
	active.endpoint.Close()
	// Wait for endpoint and stack concurrently under one shared 2 s budget
	// instead of 2 s + 2 s sequentially.
	waitAllWithTimeout("stopTunIO", 2*time.Second, active.endpoint.Wait, active.stack.Wait)
	closeRelayedConns()
}

// waitWithTimeout runs wait and gives up after timeout, logging that what did
// not finish. The goroutine that runs wait is left behind in that case.
func waitWithTimeout(what string, wait func(), timeout time.Duration) {
	waitAllWithTimeout(what, timeout, wait)
}

func waitAllWithTimeout(what string, timeout time.Duration, waits ...func()) {
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		wg.Add(len(waits))
		for _, w := range waits {
			go func(fn func()) {
				defer wg.Done()
				fn()
			}(w)
		}
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		LogError(what+": wait timed out; read side likely still blocked", "iobridge")
	}
}

// FreeMemory runs a GC and hands every free page back to the OS. It blocks
// while the GC runs, so call it off the main thread.
func FreeMemory() {
	debug.FreeOSMemory()
}

// FreeMemory2x runs two GC cycles and hands free pages back to the OS. The
// second cycle flushes Go's sync.Pool victim cache (which survives a single GC)
// so a stopped iOS session releases pooled buffers immediately before the next
// Start().
func FreeMemory2x() {
	runtime.GC()
	debug.FreeOSMemory()
}

var (
	freeMemMu      sync.Mutex
	freeMemRunning bool
	freeMemPending bool
	freeMemDouble  bool

	// freeMemorySyncFn is a hook for unit tests to verify single-flight
	// coalescing without triggering real GC pauses.
	freeMemorySyncFn = func(double bool) {
		if double {
			FreeMemory2x()
			return
		}
		FreeMemory()
	}
)

// FreeMemoryAsync schedules a single-flight background FreeMemory pass.
// Concurrent or repeated calls (e.g. rapid Stop / onTrimMemory) coalesce into
// at most one running pass plus one pending pass instead of spawning a storm
// of overlapping STW GCs.
func FreeMemoryAsync() {
	scheduleFreeMemory(false)
}

// FreeMemory2xAsync schedules a single-flight background FreeMemory2x pass
// (2x GC + FreeOSMemory), used on iOS Stop().
func FreeMemory2xAsync() {
	scheduleFreeMemory(true)
}

func scheduleFreeMemory(double bool) {
	freeMemMu.Lock()
	if double {
		freeMemDouble = true
	}
	if freeMemRunning {
		freeMemPending = true
		freeMemMu.Unlock()
		return
	}
	freeMemRunning = true
	runDouble := freeMemDouble
	freeMemDouble = false
	freeMemMu.Unlock()

	go func() {
		for {
			freeMemorySyncFn(runDouble)
			freeMemMu.Lock()
			if !freeMemPending {
				freeMemRunning = false
				freeMemMu.Unlock()
				return
			}
			freeMemPending = false
			runDouble = freeMemDouble
			freeMemDouble = false
			freeMemMu.Unlock()
		}
	}()
}
