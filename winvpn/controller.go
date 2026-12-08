package winvpn

import (
	"fmt"
	"sync"
	"time"

	slipcore "slipstream-core/core"
)

// subscriberBuffer is how many events a subscriber may be behind by before it
// is cut off.
const subscriberBuffer = 256

// Controller owns the one session of the service. It does what the Android
// service does around the core: keeps the state, tells everyone who listens
// about it, counts the traffic once a second, and decides what a lost tunnel
// means (hold the traffic with the kill switch, close without it).
//
// It talks to the core and to the TUN backend through interfaces, so all of
// this is tested without Windows.
type Controller struct {
	engine       Engine
	tun          Tun
	assetDir     string
	now          func() time.Time
	trafficEvery time.Duration
	// store keeps the request of a protected tunnel across the death of the
	// service; nil means nothing is kept.
	store SessionStore

	// opMu serializes the operations that change the session (Start, Stop, the
	// reaction to a lost tunnel): each takes seconds, and two must never run in
	// between each other's steps.
	opMu sync.Mutex

	// mu guards the fields below. It is taken before subMu, never after.
	mu         sync.Mutex
	closed     bool
	status     StatusInfo
	active     bool // the engine or the backend is up and has to be stopped
	killSwitch bool
	// tunCalled says the TUN backend was asked to start and has not been
	// stopped since. It stays true when that start failed: the backend may have
	// put the persistent guard into the system before the step that failed, and
	// only Stop can take it down.
	tunCalled   bool
	trafficStop chan struct{}
	trafficWG   sync.WaitGroup
	// tunnelLostAgain says that the tunnel a reconnect just built died before
	// the loop could declare it up. The loop then tries again instead of
	// claiming a connection that no longer exists.
	tunnelLostAgain bool

	// reconnectEvery is the wait before the next attempt to bring a held tunnel
	// back; the tests make it short. The attempt itself runs under opMu.
	reconnectEvery func(attempt int) time.Duration
	// lastStart and lastOpts are the request that brought the held session up,
	// kept so a reconnect can repeat it without the app.
	lastStart StartParams
	lastOpts  TunOptions
	// reconnectCancel and reconnectDone belong to the reconnect goroutine, if
	// one runs. reconnectMu guards them; they are not under mu because stopping
	// the goroutine must not wait while mu is held.
	reconnectMu     sync.Mutex
	reconnectCancel chan struct{}
	reconnectDone   chan struct{}

	subMu sync.Mutex
	subs  map[*Subscription]struct{}
}

// Option changes a Controller; the tests use them to move the clock.
type Option func(*Controller)

// WithClock sets the clock behind the time of a connection and of log lines.
func WithClock(now func() time.Time) Option { return func(c *Controller) { c.now = now } }

// WithTrafficInterval sets how often the traffic is reported, a second by default.
func WithTrafficInterval(d time.Duration) Option { return func(c *Controller) { c.trafficEvery = d } }

// WithReconnectBackoff sets how long a held tunnel waits before it tries to come
// back. The tests make it short.
func WithReconnectBackoff(f func(attempt int) time.Duration) Option {
	return func(c *Controller) { c.reconnectEvery = f }
}

// WithSessionStore gives the controller the place where a protected tunnel is
// kept across the death of the service. Without one nothing is kept and nothing
// is restored.
func WithSessionStore(store SessionStore) Option {
	return func(c *Controller) { c.store = store }
}

// defaultReconnectBackoff waits a second, then doubles, up to half a minute.
func defaultReconnectBackoff(attempt int) time.Duration {
	if attempt > 5 {
		attempt = 5
	}
	return min(time.Second<<attempt, 30*time.Second)
}

// NewController makes a controller for engine. tun may be nil where there is
// no TUN backend; a start in TUN mode is then refused. assetDir is the folder
// of the geo bases the core reads, the service's own.
func NewController(engine Engine, tun Tun, assetDir string, opts ...Option) *Controller {
	c := &Controller{
		engine:         engine,
		tun:            tun,
		assetDir:       assetDir,
		now:            time.Now,
		trafficEvery:   time.Second,
		reconnectEvery: defaultReconnectBackoff,
		status:         StatusInfo{State: StateDisconnected},
		subs:           map[*Subscription]struct{}{},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Status returns the state of the session now.
func (c *Controller) Status() StatusInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

// setStatus replaces the state and tells the subscribers. Publishing under mu
// keeps the events in the order the states came in.
func (c *Controller) setStatus(s StatusInfo) {
	if s.Error != "" {
		s.Error = slipcore.RedactForRelease(s.Error)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status = s
	c.publishEvent(Event{Name: EventStatus, Data: s})
}

// Start brings a session up and returns the address of the proxy in System
// Proxy mode (empty for a tunnel). It blocks for as long as the core needs, so
// the caller must not be a place that waits on it, a pipe handler is fine.
//
// A request that cannot work is refused before anything starts: ErrBadRequest
// for what is wrong with it, ErrNotSupported for a mode this service does not
// have, ErrBusy while a session is up or on its way. A start that fails leaves
// nothing running and the state "error", from which the next Start is allowed.
//
// A session held by the kill switch (StateBlocked) or left in "error" by a
// failed reconnect still has its firewall up, so a Start reconnects it in place:
// the tunnel is built again under the same rules and the traffic is never let
// out in between.
func (c *Controller) Start(p StartParams) (string, error) {
	if p.ConfigJSON == "" {
		return "", fmt.Errorf("%w: the config is empty", ErrBadRequest)
	}
	if p.Mode != ModeSystemProxy && p.Mode != ModeTun {
		return "", fmt.Errorf("%w: unknown mode %q", ErrBadRequest, p.Mode)
	}
	if p.Mode == ModeTun && c.tun == nil {
		return "", fmt.Errorf("%w: the tun mode is not available in this service", ErrNotSupported)
	}

	// A reconnect loop from a lost tunnel must not race this start. It is
	// stopped before opMu: the loop takes opMu for every attempt.
	c.stopReconnect()

	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	closed, state, wasActive, tunCalled, prevKillSwitch := c.closed, c.status.State, c.active, c.tunCalled, c.killSwitch
	c.mu.Unlock()
	if closed {
		return "", fmt.Errorf("%w: controller is closed", ErrBusy)
	}
	switch state {
	case StateConnecting, StateConnected, StateDisconnecting:
		return "", ErrBusy
	}
	if wasActive && p.Mode != ModeTun {
		return "", ErrBusy
	}

	killSwitch := p.KillSwitchOn()
	c.setStatus(StatusInfo{State: StateConnecting, Mode: p.Mode, KillSwitch: killSwitch})

	opts := TunOptions{KillSwitch: killSwitch, IPv6: p.IPv6, LanBypass: p.LanBypass, HijackDNS: p.HijackDNS}
	// Keep the request before the attempt: a restore that fails needs it to try
	// again, and the backend may hold a guard from an earlier session.
	c.mu.Lock()
	c.lastStart, c.lastOpts = p, opts
	if p.Mode == ModeTun {
		c.tunCalled = true
	}
	c.mu.Unlock()

	// The tunnel of a start that failed may have put the guard into the system.
	// The proxy mode is not protected by it, and must not start under it: take
	// the tunnel down first.
	if p.Mode != ModeTun && tunCalled {
		if err := c.tun.Stop(); err != nil {
			c.setStatus(StatusInfo{State: StateError, Mode: p.Mode, Error: err.Error(), KillSwitch: prevKillSwitch})
			return "", err
		}
		c.mu.Lock()
		c.tunCalled = false
		c.killSwitch = false
		c.mu.Unlock()
		prevKillSwitch = false
	}

	var addr string
	var err error
	switch {
	case p.Mode != ModeTun:
		addr, err = c.engine.StartProxy(p.ConfigJSON, c.assetDir)
	case tunCalled:
		// The backend may still hold the guard of the session this start
		// replaces: reconnect in place instead of taking it down first.
		err = c.tun.Restart(p.ConfigJSON, c.assetDir, opts)
	default:
		err = c.tun.Start(p.ConfigJSON, c.assetDir, opts)
	}
	if err != nil {
		// Asked, not guessed: a failed start leaves blocking rules behind only
		// sometimes, and the app tells the user "traffic blocked" on this word.
		held := p.Mode == ModeTun && c.tun.Holding()
		c.setStatus(StatusInfo{State: StateError, Mode: p.Mode, Error: err.Error(), KillSwitch: held})
		return "", err
	}

	c.mu.Lock()
	c.active = true
	c.killSwitch = killSwitch
	c.mu.Unlock()
	c.setStatus(StatusInfo{
		State:              StateConnected,
		Mode:               p.Mode,
		ListenAddr:         addr,
		ConnectedAtEpochMs: c.now().UnixMilli(),
		KillSwitch:         killSwitch,
	})
	c.startTraffic()

	// A protected tunnel is kept so a later start of the service can bring it
	// back without the app. A failure to keep it does not take the tunnel down:
	// it is up, and the guard still holds the traffic if the service dies.
	// When the user replaces a protected tunnel with an unprotected session or
	// the proxy mode, forget the old protected one so a later crash does not
	// restore what the user turned off.
	if c.store != nil {
		if p.Mode == ModeTun && killSwitch {
			if err := c.store.Save(p); err != nil {
				c.OnLog("warning", "cannot keep the session for a restore after a crash: "+err.Error(), "winvpn")
			}
		} else if err := c.store.Clear(); err != nil {
			c.OnLog("warning", "cannot forget the earlier protected session: "+err.Error(), "winvpn")
		}
	}
	return addr, nil
}

// RestoreSession brings back the protected tunnel kept by a service that died,
// if there is one. It is meant for the start of the service, before the app
// connects: the guard of the dead session is still in the system, so bringing
// the tunnel up under it does not leak.
//
// A kept session that cannot come back yet leaves the state "blocked" and is
// retried in the background; Stop is the way out. A kept file that cannot be
// read is not guessed at: the guard is released, or the PC would stay cut off
// with nothing to restore it, and the error comes back.
func (c *Controller) RestoreSession() (bool, error) {
	if c.store == nil {
		return false, nil
	}
	if c.tun == nil {
		return false, fmt.Errorf("%w: the tun mode is not available in this service", ErrNotSupported)
	}
	p, ok, err := c.store.Load()
	if err != nil {
		if stopErr := c.releaseHeldGuard(); stopErr != nil {
			c.OnLog("warning", "cannot release the guard after an unreadable session: "+stopErr.Error(), "winvpn")
		}
		return false, err
	}
	if !ok {
		return false, nil
	}
	if _, err := c.Start(p); err != nil {
		c.opMu.Lock()
		defer c.opMu.Unlock()
		ks := p.KillSwitchOn()
		c.mu.Lock()
		c.killSwitch = ks
		c.mu.Unlock()
		c.setStatus(StatusInfo{State: StateBlocked, Mode: ModeTun, Error: err.Error(), KillSwitch: ks})
		c.startReconnect()
		return true, err
	}
	return true, nil
}

// releaseHeldGuard takes down the guard a dead session left, when there is no
// session to restore under it. It is the way out of a kept file that cannot be
// read: nothing on disk says which tunnel it was, so keeping the PC cut off
// would help nobody.
func (c *Controller) releaseHeldGuard() error {
	if c.tun == nil {
		return nil
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	c.status.Mode = ModeTun
	c.tunCalled = true
	c.mu.Unlock()
	return c.stopLocked("")
}

// Stop ends the session, whatever state it is in. It is safe to call at any
// time and any number of times. A session that cannot be stopped cleanly ends
// in the state "error" and the error comes back.
func (c *Controller) Stop() error {
	c.stopReconnect()
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.stopLocked("")
}

// stopLocked is Stop with opMu held. lossReason, if not empty, is why the
// session ends (a lost tunnel): the state it ends in is "error" with it, so the
// app can tell the user, instead of "disconnected".
func (c *Controller) stopLocked(lossReason string) error {
	c.mu.Lock()
	active, mode, tunCalled, killSwitch := c.active, c.status.Mode, c.tunCalled, c.killSwitch
	state := c.status.State
	c.active = false
	c.mu.Unlock()

	// The backend is asked to stop when it is up, when a TUN start failed
	// after it may have put the guard into the system, or when an orphaned
	// persistent guard is still holding traffic in the system.
	tunHeld := tunCalled || (active && mode == ModeTun) || (c.tun != nil && c.tun.Holding())
	if !active && !tunHeld {
		c.mu.Lock()
		c.killSwitch = false
		c.lastStart = StartParams{}
		c.lastOpts = TunOptions{}
		c.mu.Unlock()
		if state != StateDisconnected {
			c.setStatus(StatusInfo{State: StateDisconnected})
		}
		if c.store != nil {
			_ = c.store.Clear()
		}
		return nil
	}

	c.setStatus(StatusInfo{State: StateDisconnecting, Mode: mode, KillSwitch: killSwitch})
	c.stopTraffic()

	var err error
	if active && mode != ModeTun {
		err = c.engine.Stop()
	}
	if tunHeld {
		if terr := c.tun.Stop(); err == nil {
			err = terr
		}
	}
	if err == nil {
		c.mu.Lock()
		if tunHeld {
			c.tunCalled = false
		}
		c.killSwitch = false
		c.lastStart = StartParams{}
		c.lastOpts = TunOptions{}
		c.mu.Unlock()
	}
	switch {
	case err != nil:
		c.setStatus(StatusInfo{State: StateError, Mode: mode, Error: err.Error(), KillSwitch: killSwitch})
	case lossReason != "":
		c.setStatus(StatusInfo{State: StateError, Mode: mode, Error: lossReason})
	default:
		c.setStatus(StatusInfo{State: StateDisconnected})
	}
	if err == nil {
		// The user said no: where the tunnel is gone, the kept session goes too,
		// or a later start of the service would bring back a session nobody
		// asked for. If the stop failed, it stays: the next start can retry.
		if c.store != nil {
			if cerr := c.store.Clear(); cerr != nil {
				c.OnLog("warning", "cannot forget the session: "+cerr.Error(), "winvpn")
			}
		}
	}
	return err
}

// Close stops the session, refuses future Starts, and cuts off every
// subscriber. For the end of the service.
func (c *Controller) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	err := c.Stop()
	c.subMu.Lock()
	for s := range c.subs {
		c.dropLocked(s)
	}
	c.subMu.Unlock()
	return err
}

// OnTunnelLost is told by the core that the device the packets come from died
// under a running session (core.TunnelHandler). It does nothing when no session
// is connected. With the kill switch the session stays up with its rules, so the
// traffic stays blocked and the controller tries to bring the tunnel back at
// once; the state is "blocked" until it succeeds or the app stops it. Without
// the kill switch the session is closed and ends in "error" with the reason.
func (c *Controller) OnTunnelLost(reason string) {
	// A loss reported while a reconnect is under way is the tunnel the loop just
	// built dying at once. Do not start a second loop; tell the running one to
	// try again, so it does not declare a connection that is already gone.
	c.mu.Lock()
	held := c.active && c.status.State == StateBlocked
	if held {
		c.tunnelLostAgain = true
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	// The reconnect loop of a previous loss takes opMu; stop it before taking
	// opMu here, or the two would wait for each other.
	c.stopReconnect()

	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	live := c.active && c.status.State == StateConnected
	hold := c.killSwitch
	mode := c.status.Mode
	c.tunnelLostAgain = false
	c.mu.Unlock()
	if !live {
		return
	}

	c.publishEvent(Event{Name: EventTunnelLost, Data: TunnelLostInfo{Reason: reason}})
	if hold {
		c.stopTraffic()
		c.setStatus(StatusInfo{State: StateBlocked, Mode: mode, Error: reason, KillSwitch: true})
		c.startReconnect()
		return
	}
	_ = c.stopLocked(reason)
}

// startReconnect runs the loop that brings a held tunnel back. The caller holds
// opMu; the loop takes it for every attempt, so Stop and Start can take over
// between attempts.
func (c *Controller) startReconnect() {
	cancel := make(chan struct{})
	done := make(chan struct{})
	c.reconnectMu.Lock()
	c.reconnectCancel, c.reconnectDone = cancel, done
	c.reconnectMu.Unlock()
	go func() {
		defer close(done)
		c.reconnectLoop(cancel)
	}()
}

// stopReconnect cancels a running reconnect loop and waits for it to end. It
// must be called without opMu held: the loop takes opMu for every attempt.
func (c *Controller) stopReconnect() {
	c.reconnectMu.Lock()
	cancel, done := c.reconnectCancel, c.reconnectDone
	c.reconnectCancel, c.reconnectDone = nil, nil
	c.reconnectMu.Unlock()
	if cancel != nil {
		close(cancel)
	}
	if done != nil {
		<-done
	}
}

// reconnectLoop brings a held tunnel back, waiting longer between attempts. It
// holds the firewall of the held session all along (the backend's Restart does
// not touch it), so a failed attempt leaves the traffic blocked rather than out.
func (c *Controller) reconnectLoop(cancel <-chan struct{}) {
	for attempt := 0; ; attempt++ {
		select {
		case <-cancel:
			return
		default:
		}

		c.opMu.Lock()
		select {
		case <-cancel:
			c.opMu.Unlock()
			return
		default:
		}
		c.mu.Lock()
		// Not c.active: a session that could not be restored yet is held by the
		// guard of the dead one, and has to be tried just the same.
		held := c.status.State == StateBlocked && c.status.Mode == ModeTun
		params, opts := c.lastStart, c.lastOpts
		c.mu.Unlock()
		if !held {
			c.opMu.Unlock()
			return
		}

		err := c.tun.Restart(params.ConfigJSON, c.assetDir, opts)
		if err == nil {
			// Do not declare a connection that Stop cancelled while the restart
			// ran: Stop is waiting for this loop and will take the session down.
			select {
			case <-cancel:
				c.opMu.Unlock()
				return
			default:
			}
			c.mu.Lock()
			again := c.tunnelLostAgain
			c.tunnelLostAgain = false
			if !again {
				c.active = true
			}
			c.mu.Unlock()
			if !again {
				c.setStatus(StatusInfo{
					State:              StateConnected,
					Mode:               ModeTun,
					ConnectedAtEpochMs: c.now().UnixMilli(),
					KillSwitch:         opts.KillSwitch,
				})
				c.startTraffic()
				c.opMu.Unlock()
				return
			}
			// It died as soon as it came up: wait and try again instead of
			// claiming a connection that no longer exists.
			c.opMu.Unlock()
			select {
			case <-cancel:
				return
			case <-time.After(c.reconnectEvery(attempt)):
			}
			continue
		}
		c.opMu.Unlock()

		c.publishEvent(Event{Name: EventLog, Data: LogInfo{
			Level:       "warning",
			Source:      "winvpn",
			TimestampMs: c.now().UnixMilli(),
			Message:     slipcore.RedactForRelease(fmt.Sprintf("reconnect attempt %d failed: %v", attempt+1, err)),
		}})
		select {
		case <-cancel:
			return
		case <-time.After(c.reconnectEvery(attempt)):
		}
	}
}

// OnLog forwards a log line of the core to the subscribers (core.LogHandler).
func (c *Controller) OnLog(level, message, source string) {
	c.publishEvent(Event{Name: EventLog, Data: LogInfo{
		Level: level, Message: message, Source: source, TimestampMs: c.now().UnixMilli(),
	}})
}

// Traffic returns the counters of the session now.
func (c *Controller) Traffic() TrafficInfo {
	up, down := c.engine.QueryTraffic()
	return TrafficInfo{UplinkBytes: up, DownlinkBytes: down, MemoryBytes: c.engine.MemoryBytes()}
}

// MemoryBytes is the memory the core holds from the system now.
func (c *Controller) MemoryBytes() int64 { return c.engine.MemoryBytes() }

// Versions returns the version of xray inside and the commit of the core.
func (c *Controller) Versions() (xray, commit string) {
	return c.engine.XrayVersion(), c.engine.BuildCommit()
}

// MeasureDelay is the "real delay" of one server, measured beside the running
// session without touching it (core.MeasureDelay). The folder of the geo bases
// is the service's own.
func (c *Controller) MeasureDelay(configJson, url string, timeoutMs int) (int64, error) {
	return c.engine.MeasureDelay(configJson, c.assetDir, url, timeoutMs)
}

// startTraffic reports the traffic every interval until stopTraffic.
func (c *Controller) startTraffic() {
	stop := make(chan struct{})
	c.mu.Lock()
	c.trafficStop = stop
	c.mu.Unlock()
	c.trafficWG.Add(1)
	go func() {
		defer c.trafficWG.Done()
		ticker := time.NewTicker(c.trafficEvery)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				c.publishEvent(Event{Name: EventTraffic, Data: c.Traffic()})
			}
		}
	}()
}

// stopTraffic ends the reports and waits until the last one is out.
func (c *Controller) stopTraffic() {
	c.mu.Lock()
	stop := c.trafficStop
	c.trafficStop = nil
	c.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	c.trafficWG.Wait()
}

// --- subscribers -------------------------------------------------------------

// Subscription is a stream of events. Read C until it is closed; it is closed
// by Close, by the end of the service, or when the reader fell too far behind:
// a client that does not read must not hold the service up. A client whose
// stream ended asks for the status again and subscribes anew.
type Subscription struct {
	C  <-chan Event
	ch chan Event
	c  *Controller
	// closed is guarded by the controller's subMu.
	closed bool
}

// Subscribe starts a stream of the events from now on.
func (c *Controller) Subscribe() *Subscription {
	ch := make(chan Event, subscriberBuffer)
	s := &Subscription{C: ch, ch: ch, c: c}
	c.subMu.Lock()
	c.subs[s] = struct{}{}
	c.subMu.Unlock()
	return s
}

// Close ends the stream. Safe to call more than once.
func (s *Subscription) Close() {
	s.c.subMu.Lock()
	defer s.c.subMu.Unlock()
	s.c.dropLocked(s)
}

func (c *Controller) dropLocked(s *Subscription) {
	if s.closed {
		return
	}
	s.closed = true
	delete(c.subs, s)
	close(s.ch)
}

// publishEvent sends an event to every subscriber. A subscriber whose buffer is
// full is dropped instead of waited for.
func (c *Controller) publishEvent(ev Event) {
	c.subMu.Lock()
	defer c.subMu.Unlock()
	for s := range c.subs {
		select {
		case s.ch <- ev:
		default:
			c.dropLocked(s)
		}
	}
}
