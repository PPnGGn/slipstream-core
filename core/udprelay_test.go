package core

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type datagram struct {
	data []byte
	addr net.Addr
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// fakePacketConn is a net.PacketConn over channels. Like a UDP socket it cuts a
// datagram that does not fit the buffer it is read into, silently.
type fakePacketConn struct {
	in     chan datagram
	out    chan datagram
	closed chan struct{}
	once   sync.Once

	mu       sync.Mutex
	deadline time.Time
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{in: make(chan datagram, 64), out: make(chan datagram, 64), closed: make(chan struct{})}
}

func (c *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	d := c.deadline
	c.mu.Unlock()
	var expired <-chan time.Time
	if !d.IsZero() {
		wait := time.Until(d)
		if wait <= 0 {
			return 0, nil, timeoutError{}
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		expired = timer.C
	}
	select {
	case dg := <-c.in:
		return copy(p, dg.data), dg.addr, nil
	case <-expired:
		return 0, nil, timeoutError{}
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.out <- datagram{append([]byte(nil), p...), addr}
	return len(p), nil
}

func (c *fakePacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *fakePacketConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}
func (c *fakePacketConn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:40000"))
}
func (c *fakePacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}
func (c *fakePacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (c *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

// fakeUDPConn is the application's side of a session as the stack hands it over.
type fakeUDPConn struct {
	*fakePacketConn
	id stack.TransportEndpointID
}

func (c *fakeUDPConn) Read([]byte) (int, error)      { return 0, errors.New("not used") }
func (c *fakeUDPConn) Write([]byte) (int, error)     { return 0, errors.New("not used") }
func (c *fakeUDPConn) RemoteAddr() net.Addr          { return c.LocalAddr() }
func (c *fakeUDPConn) ID() stack.TransportEndpointID { return c.id }

// fakeProxy dials the same fake remote for every session.
type fakeProxy struct {
	proxy.Proxy
	remote *fakePacketConn
	err    error
}

func (p fakeProxy) DialUDP(*M.Metadata) (net.PacketConn, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.remote, nil
}

// relayed is one relayed UDP session: the app talks to 8.8.8.8:53.
type relayed struct {
	app    *fakeUDPConn
	remote *fakePacketConn
	done   chan struct{}
}

var dnsServer = net.UDPAddrFromAddrPort(netip.MustParseAddrPort("8.8.8.8:53"))

func startRelay(t *testing.T, timeout time.Duration) *relayed {
	t.Helper()
	s := &relayed{
		app: &fakeUDPConn{
			fakePacketConn: newFakePacketConn(),
			id: stack.TransportEndpointID{
				LocalAddress:  tcpip.AddrFromSlice([]byte{8, 8, 8, 8}),
				LocalPort:     53,
				RemoteAddress: tcpip.AddrFromSlice([]byte{10, 10, 10, 2}),
				RemotePort:    50000,
			},
		},
		remote: newFakePacketConn(),
		done:   make(chan struct{}),
	}
	go func() {
		relayUDP(s.app, fakeProxy{remote: s.remote}, statistic.DefaultManager, timeout)
		close(s.done)
	}()
	t.Cleanup(func() { s.app.Close(); s.remote.Close() })
	return s
}

func receive(t *testing.T, c *fakePacketConn) datagram {
	t.Helper()
	select {
	case dg := <-c.out:
		return dg
	case <-time.After(2 * time.Second):
		t.Fatal("no datagram within 2 s")
		return datagram{}
	}
}

func TestRelayUDPForwardsBothWays(t *testing.T) {
	s := startRelay(t, 5*time.Second)

	s.app.in <- datagram{[]byte("query"), nil}
	got := receive(t, s.remote)
	if string(got.data) != "query" || got.addr.String() != "8.8.8.8:53" {
		t.Errorf("remote got %q to %v, want \"query\" to 8.8.8.8:53", got.data, got.addr)
	}

	s.remote.in <- datagram{[]byte("answer"), dnsServer}
	if back := receive(t, s.app.fakePacketConn); string(back.data) != "answer" {
		t.Errorf("app got %q, want \"answer\"", back.data)
	}
}

// A datagram from another address than the one the app talked to is not part
// of the session (symmetric NAT); the session goes on with the right ones.
func TestRelayUDPDropsDatagramsFromOtherAddresses(t *testing.T) {
	s := startRelay(t, 5*time.Second)
	stranger := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("6.6.6.6:53"))

	s.remote.in <- datagram{[]byte("spoof"), stranger}
	s.remote.in <- datagram{[]byte("real"), dnsServer}

	if got := receive(t, s.app.fakePacketConn); string(got.data) != "real" {
		t.Errorf("app got %q, want the datagram of the right address only", got.data)
	}
}

// The relay buffers are small: a datagram that fills one may have been cut, and
// is dropped instead of passed on damaged. The session is not harmed by it.
func TestRelayUDPDropsADatagramThatMayBeCut(t *testing.T) {
	s := startRelay(t, 5*time.Second)

	s.app.in <- datagram{make([]byte, udpRelayBuffer+500), nil}
	s.app.in <- datagram{[]byte("small"), nil}

	if got := receive(t, s.remote); string(got.data) != "small" {
		t.Errorf("remote got %d bytes, want the small datagram after the dropped one", len(got.data))
	}
}

func TestRelayUDPEndsAndClosesAfterTheTimeout(t *testing.T) {
	s := startRelay(t, 100*time.Millisecond)

	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the session is still open long after its timeout")
	}
	if !s.app.isClosed() || !s.remote.isClosed() {
		t.Errorf("app closed: %v, remote closed: %v; want both closed when the session ends", s.app.isClosed(), s.remote.isClosed())
	}
}

func TestRelayUDPGivesUpWhenTheProxyCannotDial(t *testing.T) {
	app := &fakeUDPConn{fakePacketConn: newFakePacketConn()}
	done := make(chan struct{})
	go func() {
		relayUDP(app, fakeProxy{err: errors.New("no route")}, statistic.DefaultManager, time.Second)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relayUDP did not return after a failed dial")
	}
	if !app.isClosed() {
		t.Error("the app's side is left open after a failed dial")
	}
}

// Every session used to hold two 64 KB buffers for as long as it lived, which
// is what filled the memory of the iOS extension: tens of sessions, or
// hundreds in a busy moment. Hundreds of idle sessions must now cost a small
// fraction of that.
func TestRelayUDPSessionsAreCheap(t *testing.T) {
	const sessions = 300
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	all := make([]*relayed, 0, sessions)
	for i := 0; i < sessions; i++ {
		all = append(all, startRelay(t, time.Minute))
	}
	time.Sleep(200 * time.Millisecond) // let every relay reach its first read
	after := heap()
	runtime.KeepAlive(all)

	perSession := (after - before) / sessions
	t.Logf("%d idle sessions: %d KB of heap each", sessions, perSession>>10)
	// Two 64 KB buffers alone would be 128 KB. With 8 KB buffers and 2
	// goroutines per session (plus test fakes/channels and -race overhead),
	// each session stays well under 32 KB.
	if perSession > 32<<10 {
		t.Errorf("an idle UDP session costs %d KB of heap, want <= 32 KB", perSession>>10)
	}
}

func TestRelayUDPUsesTwoGoroutinesPerSession(t *testing.T) {
	const sessions = 40
	runtime.GC()
	before := runtime.NumGoroutine()
	all := make([]*relayed, 0, sessions)
	for range sessions {
		all = append(all, startRelay(t, time.Minute))
	}
	time.Sleep(150 * time.Millisecond)
	after := runtime.NumGoroutine()
	for _, s := range all {
		_ = s.app.Close()
		_ = s.remote.Close()
	}
	for _, s := range all {
		<-s.done
	}
	// startRelay spawns 1 goroutine for relayUDP, which spawns 1 child
	// goroutine for the reverse direction = 2 goroutines per session.
	delta := after - before
	if delta > sessions*2+10 {
		t.Errorf("goroutine delta = %d for %d sessions (want <= %d, i.e. 2 per session)", delta, sessions, sessions*2+10)
	}
}

func TestRelayUDPCapDropsExcessSessions(t *testing.T) {
	origCap := maxUDPSessions
	maxUDPSessions = 3
	t.Cleanup(func() { maxUDPSessions = origCap })

	held := make([]*relayed, 0, 3)
	for range 3 {
		held = append(held, startRelay(t, 10*time.Second))
	}
	// Wait until all 3 sessions are active.
	deadline := time.Now().Add(2 * time.Second)
	for udpActiveSessions.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if udpActiveSessions.Load() != 3 {
		t.Fatalf("active sessions = %d, want 3", udpActiveSessions.Load())
	}

	// 4th session must be rejected immediately and its app conn closed.
	extra := startRelay(t, 10*time.Second)
	select {
	case <-extra.done:
	case <-time.After(2 * time.Second):
		t.Fatal("excess UDP session was not rejected at cap")
	}
	if !extra.app.isClosed() {
		t.Error("rejected UDP session left app conn open")
	}
	for _, s := range held {
		_ = s.app.Close()
		<-s.done
	}
}

func TestRelayUDPPort53ClampsIdleTimeout(t *testing.T) {
	origDNS := dnsUDPTimeout
	dnsUDPTimeout = 120 * time.Millisecond
	t.Cleanup(func() { dnsUDPTimeout = origDNS })

	// startRelay targets port 53; passing 10s must clamp to dnsUDPTimeout (120ms).
	s := startRelay(t, 10*time.Second)
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
		t.Fatal("port-53 DNS UDP session did not expire at clamped dnsUDPTimeout")
	}
}

type blockingWritePacketConn struct {
	*fakePacketConn
	writeStarted chan struct{}
}

func (c *blockingWritePacketConn) WriteTo([]byte, net.Addr) (int, error) {
	select {
	case <-c.writeStarted:
	default:
		close(c.writeStarted)
	}
	<-c.closed
	return 0, net.ErrClosed
}

func TestRelayUDPAbortsBlockedWriteToOnTimeout(t *testing.T) {
	app := &fakeUDPConn{
		fakePacketConn: newFakePacketConn(),
		id: stack.TransportEndpointID{
			LocalAddress:  tcpip.AddrFromSlice([]byte{1, 1, 1, 1}),
			LocalPort:     443,
			RemoteAddress: tcpip.AddrFromSlice([]byte{10, 0, 0, 2}),
			RemotePort:    50001,
		},
	}
	remote := &blockingWritePacketConn{
		fakePacketConn: newFakePacketConn(),
		writeStarted:   make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		relayUDP(app, fakeProxy{remote: remote.fakePacketConn}, statistic.DefaultManager, 150*time.Millisecond)
		close(done)
	}()
	// Wait: fakeProxy returns fakePacketConn; use custom proxy returning blockingWritePacketConn.
	_ = app.Close()
	<-done

	app2 := &fakeUDPConn{
		fakePacketConn: newFakePacketConn(),
		id: stack.TransportEndpointID{
			LocalAddress:  tcpip.AddrFromSlice([]byte{1, 1, 1, 1}),
			LocalPort:     443,
			RemoteAddress: tcpip.AddrFromSlice([]byte{10, 0, 0, 2}),
			RemotePort:    50002,
		},
	}
	remote2 := &blockingWritePacketConn{
		fakePacketConn: newFakePacketConn(),
		writeStarted:   make(chan struct{}),
	}
	done2 := make(chan struct{})
	go func() {
		relayUDP(app2, funcProxy{dialUDP: func(*M.Metadata) (net.PacketConn, error) { return remote2, nil }}, statistic.DefaultManager, 150*time.Millisecond)
		close(done2)
	}()
	app2.in <- datagram{[]byte("trigger-block"), nil}
	<-remote2.writeStarted

	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		_ = remote2.Close()
		t.Fatal("relayUDP stayed stuck in blocked WriteTo past timeout")
	}
}

type funcProxy struct {
	proxy.Proxy
	dialUDP func(*M.Metadata) (net.PacketConn, error)
}

func (f funcProxy) DialUDP(md *M.Metadata) (net.PacketConn, error) { return f.dialUDP(md) }

func TestIdlePacketConnClosePreventsTimerRearm(t *testing.T) {
	inner := newFakePacketConn()
	cancelled := 0
	c := &idlePacketConn{
		PacketConn: inner,
		cancel:     func() { cancelled++ },
	}
	_ = c.Close()
	_ = c.Close()
	if cancelled != 1 {
		t.Errorf("cancel called %d times, want 1", cancelled)
	}
	if err := c.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err == nil {
		t.Error("SetReadDeadline after Close succeeded, want error")
	}
	time.Sleep(50 * time.Millisecond)
	if c.expired.Load() {
		t.Error("timer fired after Close()")
	}
}

// Closing one side of a UDP session (e.g. closeRelayedConns on Stop or remote
// error) must tear down the other direction right away instead of waiting for
// the full UDP idle timeout.
func TestRelayUDPEndsImmediatelyWhenOneSideCloses(t *testing.T) {
	s := startRelay(t, 30*time.Second)

	_ = s.remote.Close()

	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
		t.Fatal("relayUDP stayed blocked after the remote side closed")
	}
	if !s.app.isClosed() {
		t.Error("app side was not closed when remote closed")
	}
}

type errWithAddrConn struct {
	net.PacketConn
	from net.Addr
	err  error
}

func (c errWithAddrConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, c.from, c.err
}

// If ReadFrom returns an error alongside a non-nil addr that does not match
// dst, symmetricNATConn must return the error instead of looping forever.
func TestSymmetricNATConnReturnsErrorWithMismatchedFrom(t *testing.T) {
	wantErr := errors.New("socket closed")
	stranger := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("6.6.6.6:53"))
	c := &symmetricNATConn{
		PacketConn: errWithAddrConn{from: stranger, err: wantErr},
		src:        "10.10.10.2:50000",
		dst:        "8.8.8.8:53",
		dstAddr:    netip.MustParseAddrPort("8.8.8.8:53"),
	}

	_, _, err := c.ReadFrom(make([]byte, 64))
	if !errors.Is(err, wantErr) {
		t.Fatalf("ReadFrom() err = %v, want %v", err, wantErr)
	}
}
