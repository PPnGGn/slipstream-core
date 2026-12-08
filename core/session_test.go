package core

import (
	"errors"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core/device"
)

// nothingRuns fails the test unless every part of a session is down.
func nothingRuns(t *testing.T) {
	t.Helper()
	if _, up := liveProxy(); up {
		t.Error("the bridge to xray is still published")
	}
	mu.Lock()
	xray := xrayInst
	mu.Unlock()
	if xray != nil {
		t.Error("xray is still running")
	}
	fdMu.Lock()
	tun := fdActive
	fdMu.Unlock()
	if tun != nil {
		t.Error("the fd tunnel is still running")
	}
	ioMu.Lock()
	ioTun := ioActive
	ioMu.Unlock()
	if ioTun != nil {
		t.Error("the io tunnel is still running")
	}
}

func memoryReturnRuns() bool {
	memReturnMu.Lock()
	defer memReturnMu.Unlock()
	return memReturn != nil
}

// Both platforms hand free memory back to the OS while a session runs, and
// stop doing it with the session. iOS, where the extension lives under a hard
// memory limit, needs it at least as much as Android.
func TestSessionReturnsMemoryOnBothPaths(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })

	t.Run("io", func(t *testing.T) {
		if err := StartIO(hardenSample, eofReadWriter{}, ""); err != nil {
			t.Fatalf("start: %v", err)
		}
		if !memoryReturnRuns() {
			t.Error("no memory return loop while the session runs")
		}
		if err := Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if memoryReturnRuns() {
			t.Error("the memory return loop outlived the session")
		}
	})

	t.Run("fd", func(t *testing.T) {
		useFileDevices(t)
		a, _ := socketPair(t)
		if err := StartFd(hardenSample, a, "", ""); err != nil {
			t.Fatalf("start: %v", err)
		}
		if !memoryReturnRuns() {
			t.Error("no memory return loop while the session runs")
		}
		if err := Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if memoryReturnRuns() {
			t.Error("the memory return loop outlived the session")
		}
	})
}

// The Network Extension of iOS lives under a limit of about 50 MB, and a UDP
// session that idles for the full minute keeps its relay buffers, goroutines
// and xray records: on an iPhone with three pages in a row the peak was 37 MB
// at 60 s, 33 MB at 30 s and 28 MB at 15 s. So the iOS session lets an idle
// UDP session go after 15 s, and the Android one keeps tun2socks' 60 s, as
// there is no such limit.
func TestUDPTimeoutDefaultPerPlatform(t *testing.T) {
	t.Cleanup(func() { _ = Stop(); _ = SetUDPTimeout(0) })
	_ = SetUDPTimeout(0)

	t.Run("iOS session", func(t *testing.T) {
		if err := StartIO(hardenSample, eofReadWriter{}, ""); err != nil {
			t.Fatalf("StartIO: %v", err)
		}
		if got := UDPTimeout(); got != 15*time.Second {
			t.Errorf("UDPTimeout() = %v while an iOS session runs, want 15s", got)
		}
		if err := Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if got := UDPTimeout(); got != 60*time.Second {
			t.Errorf("UDPTimeout() = %v after the iOS session, want the default 60s back", got)
		}
	})

	t.Run("Android session", func(t *testing.T) {
		useFileDevices(t)
		a, _ := socketPair(t)
		if err := StartFd(hardenSample, a, "", ""); err != nil {
			t.Fatalf("StartFd: %v", err)
		}
		if got := UDPTimeout(); got != 60*time.Second {
			t.Errorf("UDPTimeout() = %v while an Android session runs, want 60s", got)
		}
	})
}

// A value set by hand (debug builds, for measuring) beats the default of the
// platform, whenever it was set, and SetUDPTimeout(0) gives the default back.
func TestUDPTimeoutSetByHandBeatsThePlatformDefault(t *testing.T) {
	t.Cleanup(func() { _ = Stop(); _ = SetUDPTimeout(0) })

	if err := SetUDPTimeout(40 * time.Second); err != nil {
		t.Fatal(err)
	}
	if err := StartIO(hardenSample, eofReadWriter{}, ""); err != nil {
		t.Fatalf("StartIO: %v", err)
	}
	if got := UDPTimeout(); got != 40*time.Second {
		t.Errorf("UDPTimeout() = %v after a value set before the start, want it kept", got)
	}
	if err := SetUDPTimeout(25 * time.Second); err != nil {
		t.Fatal(err)
	}
	if got := UDPTimeout(); got != 25*time.Second {
		t.Errorf("UDPTimeout() = %v after a value set during the session, want 25s", got)
	}
	if err := SetUDPTimeout(0); err != nil {
		t.Fatal(err)
	}
	if got := UDPTimeout(); got != 15*time.Second {
		t.Errorf("UDPTimeout() = %v after SetUDPTimeout(0) in an iOS session, want its default 15s", got)
	}
}

// The default of the session is in place when the tunnel starts, which is when
// the stack takes it, and a start that fails after that must not leave it behind.
func TestUDPTimeoutDefaultIsSetForTheTunnelAndDroppedOnFailure(t *testing.T) {
	t.Cleanup(func() { _ = Stop(); _ = SetUDPTimeout(0) })

	var seen time.Duration
	err := startSession(hardenSample, "", "", 15*time.Second, func() error {
		seen = UDPTimeout()
		return errors.New("the tunnel did not come up")
	})
	if err == nil {
		t.Fatal("startSession succeeded although the tunnel failed")
	}
	if seen != 15*time.Second {
		t.Errorf("UDPTimeout() = %v when the tunnel starts, want the session's 15s", seen)
	}
	if got := UDPTimeout(); got != 60*time.Second {
		t.Errorf("UDPTimeout() = %v after the failed start, want 60s", got)
	}
}

func TestSessionFdStartsAndStops(t *testing.T) {
	useFileDevices(t)
	t.Cleanup(func() { _ = Stop() })
	a, _ := socketPair(t)

	if err := StartFd(hardenSample, a, "", ""); err != nil {
		t.Fatalf("StartFd: %v", err)
	}
	if _, ok := liveProxy(); !ok {
		t.Error("no bridge to xray while the session runs")
	}
	if !fdIsOpen(a) {
		t.Error("the descriptor is closed while the session runs")
	}

	if err := Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	nothingRuns(t)
	if fdIsOpen(a) {
		closeFd(a)
		t.Errorf("descriptor %d is still open after Stop", a)
	}
	if err := Stop(); err != nil {
		t.Errorf("a second Stop failed: %v", err)
	}
}

func TestSessionIOStartsAndStops(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })

	if err := StartIO(hardenSample, eofReadWriter{}, ""); err != nil {
		t.Fatalf("StartIO: %v", err)
	}
	if err := Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	nothingRuns(t)
}

// While a session runs, a second Start is refused and leaves the first alone;
// the descriptor the refused call was given is closed, it is the core's.
func TestSessionRefusesASecondStart(t *testing.T) {
	useFileDevices(t)
	t.Cleanup(func() { _ = Stop() })
	a, _ := socketPair(t)
	if err := StartFd(hardenSample, a, "", ""); err != nil {
		t.Fatalf("StartFd: %v", err)
	}

	c, _ := socketPair(t)
	err := StartFd(hardenSample, c, "", "")
	if err == nil {
		t.Fatal("a second StartFd succeeded while a session runs")
	}
	if fdIsOpen(c) {
		closeFd(c)
		t.Errorf("descriptor %d of the refused start is still open", c)
	}
	if _, ok := liveProxy(); !ok || !fdIsOpen(a) {
		t.Error("the refused start disturbed the running session")
	}
}

// A Start that fails halfway takes down the part that did start: xray must not
// be left running for a tunnel that never came up.
func TestSessionRollsBackWhenTheTunnelFails(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })

	if err := StartFd(hardenSample, -1, "", ""); err == nil {
		t.Fatal("StartFd with an invalid descriptor succeeded")
	}
	nothingRuns(t)

	// And the next start works.
	useFileDevices(t)
	a, _ := socketPair(t)
	if err := StartFd(hardenSample, a, "", ""); err != nil {
		t.Fatalf("StartFd after a failed start: %v", err)
	}
}

func TestSessionFailedXrayStartClosesTheDescriptor(t *testing.T) {
	a, _ := socketPair(t)

	if err := StartFd("not json", a, "", ""); err == nil {
		t.Fatal("StartFd with a broken config succeeded")
	}
	nothingRuns(t)
	if fdIsOpen(a) {
		closeFd(a)
		t.Errorf("descriptor %d is still open after a failed start", a)
	}
}

// A panic anywhere in Start comes back as an error, with everything that had
// started taken down again.
func TestSessionRecoversFromAPanicInStart(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	old := openTunDevice
	openTunDevice = func(int) (device.Device, error) { panic("boom") }
	t.Cleanup(func() { openTunDevice = old })
	a, _ := socketPair(t)

	err := StartFd(hardenSample, a, "", "")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("StartFd = %v, want an error that carries the panic", err)
	}
	nothingRuns(t)
}

// Stop that arrives while Start is still working waits for it, then takes
// everything down. Without that, Stop could run between Start's steps and the
// tunnel would come up on top of a stopped xray.
func TestSessionStopWaitsForStart(t *testing.T) {
	useFileDevices(t)
	wrapped := openTunDevice
	entered, release := make(chan struct{}), make(chan struct{})
	openTunDevice = func(fd int) (device.Device, error) {
		close(entered)
		<-release
		return wrapped(fd)
	}
	t.Cleanup(func() { _ = Stop() })
	a, _ := socketPair(t)

	startDone := make(chan error, 1)
	go func() { startDone <- StartFd(hardenSample, a, "", "") }()
	<-entered // Start has xray up and is opening the device

	stopDone := make(chan error, 1)
	go func() { stopDone <- Stop() }()
	select {
	case <-stopDone:
		t.Fatal("Stop returned while Start was still opening the device")
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	if err := <-startDone; err != nil {
		t.Fatalf("StartFd: %v", err)
	}
	if err := <-stopDone; err != nil {
		t.Fatalf("Stop: %v", err)
	}
	nothingRuns(t)
}

type stuckReadWriter struct {
	unblock chan struct{}
}

func (s stuckReadWriter) Read([]byte) (int, error) {
	<-s.unblock
	return 0, errors.New("closed")
}
func (s stuckReadWriter) Write(b []byte) (int, error) { return len(b), nil }

// stopTunIO must wait for endpoint and stack concurrently under a single ~2 s
// timeout (not 2 s + 2 s sequentially) and must not hold ioMu while waiting.
func TestStopTunIOUsesSingleTimeoutBudgetAndUnlocksMu(t *testing.T) {
	startableProxy(t)
	rw := stuckReadWriter{unblock: make(chan struct{})}
	t.Cleanup(func() { close(rw.unblock) })
	if err := startTunIO(rw); err != nil {
		t.Fatalf("startTunIO: %v", err)
	}

	start := time.Now()
	done := make(chan struct{})
	go func() {
		stopTunIO()
		close(done)
	}()

	// While stopTunIO is waiting for the stuck reader, ioMu must NOT be held.
	time.Sleep(100 * time.Millisecond)
	acquired := make(chan struct{})
	go func() {
		ioMu.Lock()
		ioMu.Unlock()
		close(acquired)
	}()
	select {
	case <-acquired:
	case <-time.After(500 * time.Millisecond):
		t.Error("stopTunIO held ioMu while waiting for stuck reader")
	}

	<-done
	if took := time.Since(start); took > 3200*time.Millisecond {
		t.Errorf("stopTunIO took %v, want single ~2s budget (not 4s sequential)", took)
	}
}

type panickingTunnelHandler struct {
	called atomic.Bool
}

func (h *panickingTunnelHandler) OnTunnelLost(string) {
	h.called.Store(true)
	panic("handler boom")
}

func TestReportTunnelLostRecoversHandlerPanic(t *testing.T) {
	h := &panickingTunnelHandler{}
	SetTunnelHandler(h)
	t.Cleanup(func() { SetTunnelHandler(nil) })

	reportTunnelLost("test loss")
	if !h.called.Load() {
		t.Fatal("OnTunnelLost was not called")
	}
}

func TestSessionStartStop20CyclesNoGoroutineLeak(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	// Warm up one cycle so package-level one-time goroutines (log delivery, etc.) exist.
	if err := StartIO(hardenSample, eofReadWriter{}, ""); err != nil {
		t.Fatalf("warm-up StartIO: %v", err)
	}
	if err := Stop(); err != nil {
		t.Fatalf("warm-up Stop: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	before := runtime.NumGoroutine()

	for i := range 20 {
		if err := StartIO(hardenSample, eofReadWriter{}, ""); err != nil {
			t.Fatalf("cycle %d StartIO: %v", i, err)
		}
		if err := Stop(); err != nil {
			t.Fatalf("cycle %d Stop: %v", i, err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	runtime.GC()
	after := runtime.NumGoroutine()
	if after > before+12 {
		t.Errorf("goroutines grew from %d to %d over 20 Start/Stop cycles", before, after)
	}
}
