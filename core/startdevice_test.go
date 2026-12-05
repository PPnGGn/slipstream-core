package core

import (
	"sync/atomic"
	"testing"

	"github.com/xjasonlyu/tun2socks/v2/core/device/iobased"
)

// fakeDevice is a packet device with nothing behind it: reads end at once, which
// lets the stack start and stop. It notes that it was closed.
type fakeDevice struct {
	*iobased.Endpoint
	closed atomic.Bool
}

func newFakeDevice(t *testing.T) *fakeDevice {
	t.Helper()
	ep, err := iobased.New(eofReadWriter{}, defaultMTU, 0)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeDevice{Endpoint: ep}
}

func (d *fakeDevice) Name() string { return "fake" }
func (d *fakeDevice) Type() string { return "fake" }
func (d *fakeDevice) Close() {
	d.closed.Store(true)
	d.Endpoint.Close()
}

// StartDevice is the tunnel of Windows: the app hands over a device that the
// platform made (a Wintun adapter) instead of a descriptor (Android) or a pipe
// (iOS). The rules are those of the descriptor: the core owns the device from
// the call on, closes it when the start fails or is refused, and closes it when
// the session stops.
func TestStartDeviceStartsAndStops(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	dev := newFakeDevice(t)

	if err := StartDevice(hardenSample, dev, ""); err != nil {
		t.Fatalf("StartDevice: %v", err)
	}
	if _, ok := liveProxy(); !ok {
		t.Error("no bridge to xray while the session runs")
	}
	if dev.closed.Load() {
		t.Error("the device is closed while the session runs")
	}
	if !memoryReturnRuns() {
		t.Error("no memory return loop while the session runs")
	}

	if err := Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	nothingRuns(t)
	if !dev.closed.Load() {
		t.Error("the device is still open after Stop")
	}
	if err := Stop(); err != nil {
		t.Errorf("a second Stop failed: %v", err)
	}
}

func TestStartDeviceCanRestart(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	for round := 1; round <= 2; round++ {
		if err := StartDevice(hardenSample, newFakeDevice(t), ""); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if err := Stop(); err != nil {
			t.Fatalf("round %d: Stop: %v", round, err)
		}
	}
}

func TestStartDeviceRefusedWhileASessionRuns(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	first := newFakeDevice(t)
	if err := StartDevice(hardenSample, first, ""); err != nil {
		t.Fatal(err)
	}

	second := newFakeDevice(t)
	if err := StartDevice(hardenSample, second, ""); err == nil {
		t.Fatal("a second StartDevice succeeded while a session runs")
	}
	if !second.closed.Load() {
		t.Error("the device of the refused start was left open: it is the core's to close")
	}
	if first.closed.Load() {
		t.Error("the refused start disturbed the running session")
	}
}

func TestStartDeviceWithABrokenConfigClosesTheDevice(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	dev := newFakeDevice(t)
	if err := StartDevice("not json", dev, ""); err == nil {
		t.Fatal("StartDevice with a broken config succeeded")
	}
	nothingRuns(t)
	if !dev.closed.Load() {
		t.Error("the device is still open after a failed start")
	}
}

// What the app does about a lost tunnel is its decision, the core only says so.
func TestStartDeviceReportsALostTunnel(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	lost := watchLoss(t)
	if err := StartDevice(hardenSample, newFakeDevice(t), ""); err != nil { // reads end at once
		t.Fatal(err)
	}
	lost.waitLoss(t)
}
