package winvpn

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func newTestController(e Engine, tun Tun, opts ...Option) (*Controller, *fakeClock) {
	clock := newFakeClock()
	all := append([]Option{WithClock(clock.Now), WithTrafficInterval(5 * time.Millisecond)}, opts...)
	c := NewController(e, tun, `C:\assets`, all...)
	return c, clock
}

// waitForState waits until the controller settles in want, failing a test that
// waits too long.
func waitForState(t *testing.T, c *Controller, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c.Status().State == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("state = %q, want %q", c.Status().State, want)
}

func TestControllerStartsSystemProxy(t *testing.T) {
	engine := newFakeEngine()
	c, clock := newTestController(engine, nil)
	t.Cleanup(func() { _ = c.Close() })
	sub := c.Subscribe()
	defer sub.Close()

	addr, err := c.Start(sysproxyParams())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if addr != "127.0.0.1:5555" {
		t.Errorf("address = %q", addr)
	}
	if engine.gotConfig != testConfig || engine.gotAssets != `C:\assets` {
		t.Errorf("the core got config %q and assets %q", engine.gotConfig, engine.gotAssets)
	}

	got := c.Status()
	if got.State != StateConnected || got.Mode != ModeSystemProxy || got.ListenAddr != addr {
		t.Errorf("status = %+v", got)
	}
	if got.ConnectedAtEpochMs != clock.Now().UnixMilli() {
		t.Errorf("connectedAt = %d, want the clock's %d", got.ConnectedAtEpochMs, clock.Now().UnixMilli())
	}
	if states := statesOf(takeEvents(t, sub, 2)); !sameStrings(states, []string{StateConnecting, StateConnected}) {
		t.Errorf("status events = %v, want connecting then connected", states)
	}
}

func TestControllerRejectsWhatCannotWork(t *testing.T) {
	engine := newFakeEngine()
	c, _ := newTestController(engine, nil)
	for name, p := range map[string]StartParams{
		"empty config": {Mode: ModeSystemProxy},
		"unknown mode": {ConfigJSON: testConfig, Mode: "teleport"},
		"no mode":      {ConfigJSON: testConfig},
	} {
		if _, err := c.Start(p); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: Start = %v, want ErrBadRequest", name, err)
		}
	}
	if start, _ := engine.calls(); start != 0 {
		t.Errorf("the core was started %d times for requests that cannot work", start)
	}
	if c.Status().State != StateDisconnected {
		t.Errorf("state = %q after refused requests", c.Status().State)
	}
}

func TestControllerTunModeNeedsABackend(t *testing.T) {
	engine := newFakeEngine()
	c, _ := newTestController(engine, nil)
	if _, err := c.Start(tunParams(false)); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("Start in tun mode without a backend = %v, want ErrNotSupported", err)
	}
	if start, _ := engine.calls(); start != 0 {
		t.Error("the proxy was started for a tun request")
	}
}

func TestControllerFailedStartIsAnErrorAndTheNextOneWorks(t *testing.T) {
	engine := newFakeEngine()
	engine.startErr = errBoom
	c, _ := newTestController(engine, nil)

	if _, err := c.Start(sysproxyParams()); !errors.Is(err, errBoom) {
		t.Fatalf("Start = %v, want the core's error", err)
	}
	if got := c.Status(); got.State != StateError || got.Error != "boom" {
		t.Errorf("status = %+v, want an error state that says why", got)
	}

	engine.mu.Lock()
	engine.startErr = nil
	engine.mu.Unlock()
	if _, err := c.Start(sysproxyParams()); err != nil {
		t.Fatalf("Start after a failed start: %v", err)
	}
	if got := c.Status(); got.State != StateConnected || got.Error != "" {
		t.Errorf("status = %+v, want connected with no leftover error", got)
	}
	_ = c.Close()
}

func TestControllerRefusesASecondStart(t *testing.T) {
	engine := newFakeEngine()
	c, _ := newTestController(engine, nil)
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Start(sysproxyParams()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(sysproxyParams()); !errors.Is(err, ErrBusy) {
		t.Fatalf("second Start = %v, want ErrBusy", err)
	}
	if start, _ := engine.calls(); start != 1 {
		t.Errorf("the core was started %d times", start)
	}
}

func TestControllerStop(t *testing.T) {
	engine := newFakeEngine()
	c, _ := newTestController(engine, nil)
	if err := c.Stop(); err != nil {
		t.Errorf("Stop with nothing running = %v, want nil", err)
	}
	if _, err := c.Start(sysproxyParams()); err != nil {
		t.Fatal(err)
	}
	sub := c.Subscribe()
	defer sub.Close()

	if err := c.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, stop := engine.calls(); stop != 1 {
		t.Errorf("the core was stopped %d times", stop)
	}
	if got := c.Status(); got.State != StateDisconnected || got.ListenAddr != "" || got.ConnectedAtEpochMs != 0 {
		t.Errorf("status after Stop = %+v", got)
	}
	var states []string
	for len(states) < 2 {
		states = append(states, statesOf(takeEvents(t, sub, 1))...)
	}
	if !sameStrings(states, []string{StateDisconnecting, StateDisconnected}) {
		t.Errorf("status events = %v", states)
	}
	if err := c.Stop(); err != nil {
		t.Errorf("a second Stop = %v", err)
	}
	if _, stop := engine.calls(); stop != 1 {
		t.Errorf("a second Stop reached the core again (%d calls)", stop)
	}
}

func TestControllerStopThatFailsIsAnError(t *testing.T) {
	engine := newFakeEngine()
	engine.stopErr = errBoom
	c, _ := newTestController(engine, nil)
	if _, err := c.Start(sysproxyParams()); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(); !errors.Is(err, errBoom) {
		t.Fatalf("Stop = %v, want the core's error", err)
	}
	if got := c.Status(); got.State != StateError {
		t.Errorf("state = %q, want error", got.State)
	}
	// And the user can start again.
	engine.mu.Lock()
	engine.stopErr = nil
	engine.mu.Unlock()
	if _, err := c.Start(sysproxyParams()); err != nil {
		t.Fatalf("Start after a failed Stop: %v", err)
	}
	_ = c.Close()
}

func TestControllerTunModeUsesTheBackendOnly(t *testing.T) {
	engine, tun := newFakeEngine(), &fakeTun{}
	c, _ := newTestController(engine, tun)

	addr, err := c.Start(tunParams(true))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if addr != "" {
		t.Errorf("a tunnel has no proxy address, got %q", addr)
	}
	if tun.gotOpts != (TunOptions{KillSwitch: true, IPv6: true, LanBypass: true, HijackDNS: true}) || tun.gotConfig != testConfig {
		t.Errorf("the backend got %+v, config %q", tun.gotOpts, tun.gotConfig)
	}
	if start, _ := engine.calls(); start != 0 {
		t.Error("the proxy mode was started for a tunnel")
	}
	if got := c.Status(); got.State != StateConnected || got.Mode != ModeTun {
		t.Errorf("status = %+v", got)
	}

	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, stop := tun.calls(); stop != 1 {
		t.Errorf("the backend was stopped %d times", stop)
	}
	if _, stop := engine.calls(); stop != 0 {
		t.Error("Stop went to the proxy engine for a tunnel session")
	}
}

// A TUN request that does not carry the kill switch means "on": the backend is
// asked for it, and a lost tunnel will hold the traffic instead of letting it
// out with the real address.
func TestControllerTunKillSwitchDefaultsOn(t *testing.T) {
	tun := &fakeTun{}
	c, _ := newTestController(newFakeEngine(), tun)
	t.Cleanup(func() { _ = c.Close() })

	if _, err := c.Start(tunParamsDefault()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !tun.gotOpts.KillSwitch {
		t.Error("the tunnel was started without the kill switch for a request that did not ask for it off")
	}
	if !c.killSwitch {
		t.Error("the controller will not hold the traffic when this tunnel drops")
	}
}

func TestControllerFailedTunStartIsAnError(t *testing.T) {
	tun := &fakeTun{startErr: errBoom}
	c, _ := newTestController(newFakeEngine(), tun)
	if _, err := c.Start(tunParams(false)); !errors.Is(err, errBoom) {
		t.Fatalf("Start = %v", err)
	}
	if got := c.Status(); got.State != StateError || got.Error != "boom" {
		t.Errorf("status = %+v", got)
	}
}

// The app shows "traffic blocked" on the word of KillSwitch, so a failed start
// must say it only when blocking rules really are in place. Trying twice does
// not put any there by itself.
func TestControllerFailedTunStartSaysWhetherTheTrafficIsHeld(t *testing.T) {
	for _, holding := range []bool{false, true} {
		tun := &fakeTun{startErr: errBoom, restartErr: errBoom, holding: holding}
		c, _ := newTestController(newFakeEngine(), tun)
		for attempt := 1; attempt <= 2; attempt++ {
			if _, err := c.Start(tunParams(true)); err == nil {
				t.Fatal("Start succeeded")
			}
			if got := c.Status(); got.State != StateError || got.KillSwitch != holding {
				t.Errorf("holding %t, attempt %d: status = %+v", holding, attempt, got)
			}
		}
		_ = c.Close()
	}
}

// A tunnel that failed to start may have put the guard into the system. Stop is
// the only thing that takes it down, and it works without a running session.
func TestControllerStopAfterFailedTunStartReleasesTheGuard(t *testing.T) {
	tun := &fakeTun{startErr: errBoom}
	c, _ := newTestController(newFakeEngine(), tun)
	if _, err := c.Start(tunParams(true)); err == nil {
		t.Fatal("Start succeeded")
	}
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, stop := tun.calls(); stop != 1 {
		t.Errorf("the guard was released %d times, want once", stop)
	}
}

// The System Proxy mode is not protected by the guard. Starting it after a
// tunnel that failed must take that tunnel down first, or the proxy would run
// under a block meant for the tunnel.
func TestControllerProxyStartTakesAFailedTunnelDown(t *testing.T) {
	tun := &fakeTun{startErr: errBoom}
	c, _ := newTestController(newFakeEngine(), tun)
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Start(tunParams(true)); err == nil {
		t.Fatal("the tunnel started")
	}
	if _, err := c.Start(sysproxyParams()); err != nil {
		t.Fatalf("Start in the proxy mode: %v", err)
	}
	if _, stop := tun.calls(); stop != 1 {
		t.Errorf("the failed tunnel was stopped %d times, want once", stop)
	}
	if got := c.Status(); got.State != StateConnected || got.Mode != ModeSystemProxy {
		t.Errorf("status = %+v", got)
	}
}

// A protected tunnel leaves its request on disk, so a service that dies and is
// started again can bring the tunnel back without the app. A stop is the user
// saying no: the file goes.
func TestControllerKeepsAProtectedSession(t *testing.T) {
	tun, store := &fakeTun{}, &fakeStore{}
	c, _ := newTestController(newFakeEngine(), tun, WithSessionStore(store))
	if _, err := c.Start(tunParams(true)); err != nil {
		t.Fatal(err)
	}
	if !store.kept() {
		t.Fatal("the protected session was not kept")
	}
	store.mu.Lock()
	saved := store.saved
	store.mu.Unlock()
	if saved.ConfigJSON != testConfig || saved.Mode != ModeTun || !saved.KillSwitchOn() || !saved.IPv6 || !saved.LanBypass || !saved.HijackDNS {
		t.Errorf("kept %+v", saved)
	}
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if store.kept() {
		t.Error("the session is kept after Stop")
	}
}

// Only a protected tunnel is worth restoring: without the kill switch there is
// no guard that could hold the traffic, and the System Proxy mode has nothing
// to restore.
func TestControllerKeepsNoSessionItCannotProtect(t *testing.T) {
	for name, params := range map[string]StartParams{
		"no kill switch": tunParams(false),
		"system proxy":   sysproxyParams(),
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeStore{}
			c, _ := newTestController(newFakeEngine(), &fakeTun{}, WithSessionStore(store))
			t.Cleanup(func() { _ = c.Close() })
			if _, err := c.Start(params); err != nil {
				t.Fatal(err)
			}
			if store.kept() {
				t.Error("a session that cannot be protected was kept")
			}
		})
	}
}

func TestControllerKeepsNoSessionAfterAFailedStart(t *testing.T) {
	store := &fakeStore{}
	c, _ := newTestController(newFakeEngine(), &fakeTun{startErr: errBoom}, WithSessionStore(store))
	if _, err := c.Start(tunParams(true)); err == nil {
		t.Fatal("Start succeeded")
	}
	if store.kept() {
		t.Error("a session that never came up was kept")
	}
}

// A service that starts with a kept session brings it back on its own, before
// the app says anything.
func TestControllerRestoresAKeptSession(t *testing.T) {
	tun, store := &fakeTun{}, &fakeStore{}
	store.put(tunParams(true))
	c, _ := newTestController(newFakeEngine(), tun, WithSessionStore(store))
	t.Cleanup(func() { _ = c.Close() })

	restored, err := c.RestoreSession()
	if err != nil {
		t.Fatalf("RestoreSession: %v", err)
	}
	if !restored {
		t.Fatal("RestoreSession found nothing")
	}
	if got := c.Status(); got.State != StateConnected || got.Mode != ModeTun {
		t.Errorf("status = %+v, want a connected tunnel", got)
	}
	if start, _ := tun.calls(); start != 1 {
		t.Errorf("the tunnel was started %d times", start)
	}
	if !tun.gotOpts.KillSwitch {
		t.Error("the restored tunnel has no kill switch")
	}
}

func TestControllerRestoreWithoutASessionDoesNothing(t *testing.T) {
	tun := &fakeTun{}
	c, _ := newTestController(newFakeEngine(), tun, WithSessionStore(&fakeStore{}))
	t.Cleanup(func() { _ = c.Close() })

	restored, err := c.RestoreSession()
	if restored || err != nil {
		t.Errorf("RestoreSession = %v, %v; want nothing", restored, err)
	}
	if start, _ := tun.calls(); start != 0 {
		t.Error("a tunnel was started without a session")
	}
}

// A kept session that cannot be brought back yet (the server is unreachable,
// say) leaves the traffic blocked and is retried: the guard of the dead session
// is still in the system, so there is no leak while the retries fail.
func TestControllerFailedRestoreStaysBlockedAndKeepsTrying(t *testing.T) {
	tun, store := &fakeTun{startErr: errBoom, restartErr: errBoom}, &fakeStore{}
	store.put(tunParams(true))
	c, _ := newTestController(newFakeEngine(), tun, WithSessionStore(store),
		WithReconnectBackoff(func(int) time.Duration { return time.Millisecond }))
	t.Cleanup(func() { _ = c.Close() })

	restored, err := c.RestoreSession()
	if !restored || err == nil {
		t.Fatalf("RestoreSession = %v, %v; want the session and its error", restored, err)
	}
	if got := c.Status(); got.State != StateBlocked {
		t.Errorf("state = %q, want blocked", got.State)
	}
	if _, stop := tun.calls(); stop != 0 {
		t.Error("a failed restore took the guard down")
	}

	tun.setRestartErr(nil)
	waitForState(t, c, StateConnected)
}

// Stop is the way out of a session that could not be restored: it takes the
// guard down (the backend's Stop does) and forgets the kept session.
func TestControllerStopAfterFailedRestoreReleases(t *testing.T) {
	tun, store := &fakeTun{startErr: errBoom, restartErr: errBoom}, &fakeStore{}
	store.put(tunParams(true))
	c, _ := newTestController(newFakeEngine(), tun, WithSessionStore(store),
		WithReconnectBackoff(func(int) time.Duration { return time.Hour }))
	if _, err := c.RestoreSession(); err == nil {
		t.Fatal("RestoreSession succeeded")
	}
	waitForState(t, c, StateBlocked)

	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := c.Status().State; got != StateDisconnected {
		t.Errorf("state after Stop = %q", got)
	}
	if _, stop := tun.calls(); stop != 1 {
		t.Errorf("the guard was released %d times, want once", stop)
	}
	if store.kept() {
		t.Error("the session is still kept after Stop")
	}
}

// A kept session that cannot be read must not leave the PC cut off with no way
// back: the service lets the guard go and says what was wrong.
func TestControllerUnreadableSessionReleasesTheGuard(t *testing.T) {
	tun, store := &fakeTun{}, &fakeStore{loadErr: errBoom}
	c, _ := newTestController(newFakeEngine(), tun, WithSessionStore(store))
	t.Cleanup(func() { _ = c.Close() })

	restored, err := c.RestoreSession()
	if restored || err == nil {
		t.Fatalf("RestoreSession = %v, %v; want the error", restored, err)
	}
	if _, stop := tun.calls(); stop == 0 {
		t.Error("the guard of an unreadable session stays up")
	}
}

func TestControllerPublishesTrafficOnlyWhileConnected(t *testing.T) {
	engine := newFakeEngine()
	engine.up, engine.down, engine.mem = 100, 200, 4096
	c, _ := newTestController(engine, nil)
	sub := c.Subscribe()
	defer sub.Close()

	if _, err := c.Start(sysproxyParams()); err != nil {
		t.Fatal(err)
	}
	var traffic *TrafficInfo
	for traffic == nil {
		for _, ev := range takeEvents(t, sub, 1) {
			if ev.Name == EventTraffic {
				tr := ev.Data.(TrafficInfo)
				traffic = &tr
			}
		}
	}
	if *traffic != (TrafficInfo{UplinkBytes: 100, DownlinkBytes: 200, MemoryBytes: 4096}) {
		t.Errorf("traffic = %+v", *traffic)
	}

	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	// Drain what was already sent, then make sure the ticker is really gone.
	time.Sleep(30 * time.Millisecond)
	for len(sub.C) > 0 {
		<-sub.C
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(sub.C); n != 0 {
		t.Errorf("%d events arrived after Stop", n)
	}
}

// With the kill switch on, a tunnel that died under the session leaves the
// traffic blocked while the controller tries to bring it back. A failing
// reconnect keeps it blocked and does not tear the firewall down.
func TestControllerTunnelLostWithKillSwitchBlocks(t *testing.T) {
	tun := &fakeTun{restartErr: errBoom}
	c, _ := newTestController(newFakeEngine(), tun, WithReconnectBackoff(func(int) time.Duration { return time.Hour }))
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Start(tunParams(true)); err != nil {
		t.Fatal(err)
	}
	sub := c.Subscribe()
	defer sub.Close()

	c.OnTunnelLost("the adapter went away")

	got := c.Status()
	if got.State != StateBlocked || got.Error != "the adapter went away" {
		t.Errorf("status = %+v, want blocked with the reason", got)
	}
	if _, stop := tun.calls(); stop != 0 {
		t.Error("the tunnel was torn down although the kill switch should hold it")
	}
	lost := waitForEvent(t, sub, func(ev Event) bool { return ev.Name == EventTunnelLost })
	if lost.Data.(TunnelLostInfo).Reason != "the adapter went away" {
		t.Errorf("tunnel_lost event = %+v", lost)
	}

	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := c.Status(); got.State != StateDisconnected {
		t.Errorf("state after Stop = %q", got.State)
	}
	if _, stop := tun.calls(); stop != 1 {
		t.Errorf("the tunnel was stopped %d times", stop)
	}
}

// A lost tunnel with the kill switch comes back by itself, and the firewall is
// never taken down: Stop is the only thing that ends the session.
func TestControllerReconnectsAfterTunnelLossWithKillSwitch(t *testing.T) {
	tun := &fakeTun{}
	c, _ := newTestController(newFakeEngine(), tun, WithReconnectBackoff(func(int) time.Duration { return time.Millisecond }))
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Start(tunParams(true)); err != nil {
		t.Fatal(err)
	}

	c.OnTunnelLost("gone")
	waitForState(t, c, StateConnected)

	if _, stop := tun.calls(); stop != 0 {
		t.Error("the reconnect closed the firewall: Stop was called")
	}
	if n := tun.restarts(); n == 0 {
		t.Error("the tunnel was not restarted")
	}
	if got := c.Status(); got.State != StateConnected || got.Error != "" {
		t.Errorf("status = %+v, want connected with no error", got)
	}
}

// Start while blocked reconnects in place: it must not Stop the held session
// first, or the traffic would go out with the real address in between.
func TestControllerStartFromBlockedReconnectsWithoutStopping(t *testing.T) {
	tun := &fakeTun{restartErr: errBoom}
	c, _ := newTestController(newFakeEngine(), tun, WithReconnectBackoff(func(int) time.Duration { return time.Hour }))
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Start(tunParams(true)); err != nil {
		t.Fatal(err)
	}
	c.OnTunnelLost("gone")
	waitForState(t, c, StateBlocked)

	tun.setRestartErr(nil)
	if _, err := c.Start(tunParams(true)); err != nil {
		t.Fatalf("Start while blocked: %v", err)
	}
	if got := c.Status().State; got != StateConnected {
		t.Errorf("state = %q, want connected", got)
	}
	if _, stop := tun.calls(); stop != 0 {
		t.Error("Start while blocked took the firewall down with Stop")
	}
	if n := tun.restarts(); n == 0 {
		t.Error("Start while blocked did not restart the tunnel")
	}
}

// A Start while blocked may carry other choices: the tunnel is rebuilt with them
// in place, not stopped first (the backend moves its rules and its guard under
// the held traffic), and turning the kill switch off forgets the kept session.
func TestControllerStartFromBlockedAppliesNewOptions(t *testing.T) {
	tun, store := &fakeTun{restartErr: errBoom}, &fakeStore{}
	c, _ := newTestController(newFakeEngine(), tun, WithSessionStore(store),
		WithReconnectBackoff(func(int) time.Duration { return time.Hour }))
	t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Start(tunParams(true)); err != nil {
		t.Fatal(err)
	}
	if !c.Status().KillSwitch || !store.kept() {
		t.Fatalf("status = %+v, kept = %v; want killSwitch reported and session kept", c.Status(), store.kept())
	}
	c.OnTunnelLost("gone")
	waitForState(t, c, StateBlocked)
	if !c.Status().KillSwitch {
		t.Errorf("blocked status = %+v, want killSwitch true", c.Status())
	}

	tun.setRestartErr(nil)
	if _, err := c.Start(tunParams(false)); err != nil {
		t.Fatalf("Start while blocked: %v", err)
	}
	if _, stop := tun.calls(); stop != 0 {
		t.Error("Start while blocked took the tunnel down")
	}
	tun.mu.Lock()
	got := tun.gotOpts
	tun.mu.Unlock()
	if got.KillSwitch {
		t.Error("the new request (kill switch off) did not reach the tunnel")
	}
	if n := tun.restarts(); n == 0 {
		t.Error("Start while blocked did not restart the tunnel")
	}
	if st := c.Status(); st.State != StateConnected || st.KillSwitch {
		t.Errorf("status = %+v, want connected with killSwitch false", st)
	}
	if store.kept() {
		t.Error("the protected session stayed on disk after reconnecting with the kill switch off")
	}
}

// Stop is the only thing that ends a held session, and it ends the reconnect
// loop too.
func TestControllerStopCancelsReconnect(t *testing.T) {
	tun := &fakeTun{restartErr: errBoom}
	c, _ := newTestController(newFakeEngine(), tun, WithReconnectBackoff(func(int) time.Duration { return time.Millisecond }))
	if _, err := c.Start(tunParams(true)); err != nil {
		t.Fatal(err)
	}
	c.OnTunnelLost("gone")
	waitForState(t, c, StateBlocked)
	time.Sleep(10 * time.Millisecond) // let a few attempts fail

	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := c.Status().State; got != StateDisconnected {
		t.Errorf("state after Stop = %q", got)
	}
	if _, stop := tun.calls(); stop != 1 {
		t.Errorf("the tunnel was stopped %d times", stop)
	}
	before := tun.restarts()
	time.Sleep(20 * time.Millisecond)
	if after := tun.restarts(); after != before {
		t.Errorf("the reconnect kept trying after Stop: %d -> %d", before, after)
	}
}

// Without the kill switch the session is closed and the user is told why.
func TestControllerTunnelLostWithoutKillSwitchCloses(t *testing.T) {
	tun := &fakeTun{}
	c, _ := newTestController(newFakeEngine(), tun)
	if _, err := c.Start(tunParams(false)); err != nil {
		t.Fatal(err)
	}
	c.OnTunnelLost("the adapter went away")

	got := c.Status()
	if got.State != StateError || got.Error != "the adapter went away" {
		t.Errorf("status = %+v, want an error with the reason", got)
	}
	if _, stop := tun.calls(); stop != 1 {
		t.Errorf("the tunnel was stopped %d times", stop)
	}
}

func TestControllerIgnoresALossWhenNothingRuns(t *testing.T) {
	c, _ := newTestController(newFakeEngine(), &fakeTun{})
	c.OnTunnelLost("late news")
	if got := c.Status(); got.State != StateDisconnected {
		t.Errorf("state = %q, a stale loss must change nothing", got.State)
	}
}

func TestControllerForwardsLogLines(t *testing.T) {
	c, clock := newTestController(newFakeEngine(), nil)
	sub := c.Subscribe()
	defer sub.Close()
	c.OnLog("warning", "something odd", "xray")
	ev := takeEvents(t, sub, 1)[0]
	want := LogInfo{Level: "warning", Message: "something odd", Source: "xray", TimestampMs: clock.Now().UnixMilli()}
	if ev.Name != EventLog || ev.Data.(LogInfo) != want {
		t.Errorf("event = %+v, want a log event %+v", ev, want)
	}
}

// A client that does not read must not hold the service up: its subscription
// is closed, and it finds out by the end of its stream.
func TestSubscriberThatFallsBehindIsClosed(t *testing.T) {
	c, _ := newTestController(newFakeEngine(), nil)
	slow := c.Subscribe()
	fast := c.Subscribe()
	defer fast.Close()

	done := make(chan struct{})
	go func() { // keeps up
		for range fast.C {
		}
		close(done)
	}()
	for range 500 {
		c.OnLog("info", "x", "xray")
	}

	closed := false
	deadline := time.After(2 * time.Second)
	for !closed {
		select {
		case _, ok := <-slow.C:
			closed = !ok
		case <-deadline:
			t.Fatal("the slow subscription was never closed")
		}
	}
	// The fast one is still open.
	select {
	case <-done:
		t.Error("the subscription that kept up was closed too")
	default:
	}
}

func TestSubscriptionCloseIsSafeTwice(t *testing.T) {
	c, _ := newTestController(newFakeEngine(), nil)
	sub := c.Subscribe()
	sub.Close()
	sub.Close()
	c.OnLog("info", "x", "xray") // must not panic on the closed one
}

// Start and Stop from several places at once leave a consistent controller.
func TestControllerSurvivesConcurrentStartAndStop(t *testing.T) {
	engine := newFakeEngine()
	c, _ := newTestController(engine, nil)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = c.Start(sysproxyParams()) }()
		go func() { defer wg.Done(); _ = c.Stop() }()
	}
	wg.Wait()
	_ = c.Stop()
	if got := c.Status(); got.State != StateDisconnected {
		t.Errorf("final state = %q", got.State)
	}
}

func TestControllerCloseStopsARunningSession(t *testing.T) {
	engine := newFakeEngine()
	c, _ := newTestController(engine, nil)
	if _, err := c.Start(sysproxyParams()); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, stop := engine.calls(); stop != 1 {
		t.Errorf("the core was stopped %d times", stop)
	}
}

func TestControllerStartRefusedAfterClose(t *testing.T) {
	engine := newFakeEngine()
	c, _ := newTestController(engine, nil)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Start(sysproxyParams()); err == nil {
		t.Fatal("Start succeeded after Controller.Close()")
	}
}

func TestControllerStopClearsLastStartCredentials(t *testing.T) {
	engine := newFakeEngine()
	c, _ := newTestController(engine, nil)
	if _, err := c.Start(sysproxyParams()); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	cfg := c.lastStart.ConfigJSON
	c.mu.Unlock()
	if cfg != "" {
		t.Errorf("lastStart.ConfigJSON retained after clean Stop: %q", cfg)
	}
}

func TestControllerStopReleasesOrphanedGuardWhenHolding(t *testing.T) {
	tun := &fakeTun{holding: true}
	c, _ := newTestController(newFakeEngine(), tun)
	if err := c.Stop(); err != nil {
		t.Fatalf("Stop with orphaned guard: %v", err)
	}
	if _, stops := tun.calls(); stops != 1 {
		t.Errorf("tun.Stop called %d times, want 1 to release orphaned guard", stops)
	}
}

func TestControllerStatusErrorRedactsDestinationsInRelease(t *testing.T) {
	engine := newFakeEngine()
	engine.startErr = errors.New("dial tcp 93.184.216.34:443: refused")
	c, _ := newTestController(engine, nil)

	_, _ = c.Start(sysproxyParams())
	if got := c.Status().Error; got == "" || got == engine.startErr.Error() {
		t.Errorf("Status.Error in release leaked address: %q", got)
	}
}
