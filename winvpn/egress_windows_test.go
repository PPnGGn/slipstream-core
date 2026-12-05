//go:build windows

package winvpn

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	slipcore "slipstream-core/core"
)

// withEgress sets the indices the controller reads for the length of a test.
func withEgress(t *testing.T, v4, v6 uint32) {
	t.Helper()
	oldV4, oldV6 := egressV4.Load(), egressV6.Load()
	egressV4.Store(v4)
	egressV6.Store(v6)
	t.Cleanup(func() { egressV4.Store(oldV4); egressV6.Store(oldV6) })
}

// sockoptsOf runs controlEgress on a socket that is about to be made towards
// address, then reads the two interface options back from that socket.
func sockoptsOf(t *testing.T, network, address string) (v4, v6 int, controlErr error) {
	t.Helper()
	d := net.Dialer{
		Timeout: 100 * time.Millisecond, // the address is one nobody answers
		Control: func(n, a string, c syscall.RawConn) error {
			controlErr = controlEgress(n, a, c)
			_ = c.Control(func(fd uintptr) {
				h := windows.Handle(fd)
				v4, _ = windows.GetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf)
				v6, _ = windows.GetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf)
			})
			return controlErr
		},
	}
	conn, err := d.Dial(network, address)
	if err == nil {
		conn.Close()
	}
	return v4, v6, controlErr
}

// realIfIndex is the index of an interface that exists on this PC: Windows
// refuses an index it does not know, for both options.
func realIfIndex(t *testing.T) uint32 {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			return uint32(i.Index)
		}
	}
	t.Skip("no network interface is up")
	return 0
}

// The way the core's own sockets are kept out of the tunnel: the interface
// options of the socket. IP_UNICAST_IF must be given the index in network byte
// order (given in host order Windows answers "the address is not valid in its
// context"), and reading it back gives the index as it is; IPV6_UNICAST_IF is as
// it is both ways. That the call succeeds at all is the proof of the byte order.
func TestControlEgressTiesAnIPv4SocketToTheInterface(t *testing.T) {
	idx := realIfIndex(t)
	withEgress(t, idx, 0)
	v4, _, err := sockoptsOf(t, "tcp4", "192.0.2.1:80")
	if err != nil {
		t.Fatalf("controlEgress: %v", err)
	}
	if uint32(v4) != idx {
		t.Errorf("IP_UNICAST_IF reads back %d, want %d", v4, idx)
	}
}

func TestControlEgressTiesAnIPv6SocketToTheInterface(t *testing.T) {
	idx := realIfIndex(t)
	withEgress(t, 0, idx)
	_, v6, err := sockoptsOf(t, "tcp6", "[2001:db8::1]:80")
	if err != nil {
		t.Fatalf("controlEgress: %v", err)
	}
	if uint32(v6) != idx {
		t.Errorf("IPV6_UNICAST_IF reads back %d, want %d", v6, idx)
	}
}

// A dual-stack socket takes both options, and one of them is enough.
func TestControlEgressDualStackNeedsOnlyOneOption(t *testing.T) {
	idx := realIfIndex(t)
	withEgress(t, idx, 0) // an IPv4 way out only
	if _, _, err := sockoptsOf(t, "tcp", "192.0.2.1:80"); err != nil {
		t.Errorf("a socket of unspecified family was refused with an IPv4 adapter chosen: %v", err)
	}
}

// The socket xray makes for its UDP traffic: a listener on the wildcard address
// that then sends to the server. Go makes it IPv6 with the IPv4 half on, and
// shows the controller the network "udp6", and the address of the server.
func listenerSockopts(t *testing.T, serverAddr string) (v4, v6 int, controlErr error) {
	t.Helper()
	var lc net.ListenConfig
	lc.Control = func(network, _ string, c syscall.RawConn) error {
		controlErr = controlEgress(network, serverAddr, c)
		_ = c.Control(func(fd uintptr) {
			h := windows.Handle(fd)
			v4, _ = windows.GetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf)
			v6, _ = windows.GetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf)
		})
		return controlErr
	}
	p, err := lc.ListenPacket(context.Background(), "udp", "0.0.0.0:0")
	if err == nil {
		p.Close()
	}
	return v4, v6, controlErr
}

// The live finding behind planUnicast: the sockets xray opened for DNS did not
// leave through the adapter, 16000 of them piled up in seconds, and the queries
// got no answer. Both options of such a socket must name the adapter of the
// IPv4 way out, whatever the IPv6 table says (here: another interface).
func TestControlEgressTiesAWildcardUDPListenerToTheIPv4Adapter(t *testing.T) {
	idx := realIfIndex(t)
	withEgress(t, idx, 1) // the IPv6 answer is some other interface (1 exists on every PC: loopback)
	v4, v6, err := listenerSockopts(t, "192.0.2.1:53")
	if err != nil {
		t.Fatalf("controlEgress: %v", err)
	}
	if uint32(v4) != idx || uint32(v6) != idx {
		t.Errorf("IP_UNICAST_IF %d, IPV6_UNICAST_IF %d; both want %d (the IPv4 adapter)", v4, v6, idx)
	}
}

// With no IPv6 way out the socket for an IPv4 server is still tied.
func TestControlEgressTiesAWildcardUDPListenerWithoutAnIPv6Way(t *testing.T) {
	idx := realIfIndex(t)
	withEgress(t, idx, 0)
	if _, _, err := listenerSockopts(t, "192.0.2.1:53"); err != nil {
		t.Errorf("a listener for an IPv4 server was refused with an IPv4 adapter chosen: %v", err)
	}
}

// A socket that cannot be tied must not be let out: it would go through the
// tunnel to the server that the tunnel is made for. Better a failed connection.
func TestControlEgressFailsClosed(t *testing.T) {
	withEgress(t, 0, realIfIndex(t)) // no IPv4 way out
	if _, _, err := sockoptsOf(t, "tcp4", "192.0.2.1:80"); err == nil {
		t.Error("an IPv4 socket was let out with no IPv4 adapter to tie it to")
	}
}

func TestControlEgressDoesNothingOutsideATunnel(t *testing.T) {
	withEgress(t, 0, 0)
	v4, _, err := sockoptsOf(t, "tcp4", "192.0.2.1:80")
	if err != nil || v4 != 0 {
		t.Errorf("v4 option %d, error %v: with no tunnel the sockets are left alone", v4, err)
	}
}

// Loopback is no way out of the PC and no part of the tunnel: a connection to a
// program on this machine must not be tied to a network adapter, where it would
// not arrive.
func TestControlEgressLeavesLoopbackAlone(t *testing.T) {
	idx := realIfIndex(t)
	withEgress(t, idx, idx)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	v4, _, err := sockoptsOf(t, "tcp4", l.Addr().String())
	if err != nil || v4 != 0 {
		t.Errorf("v4 option %d, error %v: a loopback connection was tied to an adapter", v4, err)
	}
}

// --- against the real routing table ---------------------------------------

func defaultRoutesOrSkip(t *testing.T) []routeEntry {
	t.Helper()
	routes, err := readDefaultRoutes(windows.AF_INET)
	if err != nil {
		t.Fatalf("readDefaultRoutes: %v", err)
	}
	if len(routes) == 0 {
		t.Skip("this PC has no IPv4 default route")
	}
	return routes
}

func TestReadDefaultRoutesFindsTheWayOut(t *testing.T) {
	for _, r := range defaultRoutesOrSkip(t) {
		if r.PrefixLen != 0 || r.IfIndex == 0 || r.LUID == 0 {
			t.Errorf("route %+v is not a default route of a real adapter", r)
		}
	}
}

// What the service does at the start of a tunnel, minus the tunnel: find the
// adapter, learn its DNS servers, put the core's resolver in place. The names
// of servers then resolve through the physical adapter.
func TestStartEgressWorksAgainstThisPC(t *testing.T) {
	defaultRoutesOrSkip(t)
	before := net.DefaultResolver
	plain, plainErr := net.DefaultResolver.LookupHost(context.Background(), "example.com")

	e, err := startEgress(netip.MustParseAddr("10.77.8.9"))
	if err != nil {
		t.Fatalf("startEgress: %v", err)
	}
	if egressV4.Load() == 0 {
		t.Error("no IPv4 adapter chosen on a PC with an IPv4 default route")
	}
	if net.DefaultResolver == before {
		t.Error("the resolver of the core was not put in place")
	}

	if plainErr == nil && len(plain) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if got, err := net.DefaultResolver.LookupHost(ctx, "example.com"); err != nil || len(got) == 0 {
			t.Errorf("lookup through the physical adapter: %v, %v", got, err)
		}
	}

	e.Close()
	if egressV4.Load() != 0 || egressV6.Load() != 0 {
		t.Error("the sockets are still tied to an adapter after Close")
	}
	if net.DefaultResolver != before {
		t.Error("the resolver was not given back")
	}
	e.Close() // twice is fine
}

// The choice of the adapter is the first thing to look at when a tunnel carries
// nothing (another VPN of the PC may have a better default route than the
// cable), so the log of the service says which one it was.
type captureLog struct {
	mu    sync.Mutex
	lines []string
}

func (c *captureLog) OnLog(level, message, source string) {
	c.mu.Lock()
	c.lines = append(c.lines, message)
	c.mu.Unlock()
}

func (c *captureLog) has(substr string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range c.lines {
		if strings.Contains(l, substr) {
			return true
		}
	}
	return false
}

func TestStartEgressLogsTheAdapterItChose(t *testing.T) {
	defaultRoutesOrSkip(t)
	logs := &captureLog{}
	slipcore.SetLogHandler(logs)
	t.Cleanup(func() { slipcore.SetLogHandler(nil) })

	e, err := startEgress(netip.MustParseAddr("10.77.8.9"))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	want := fmt.Sprintf("interface %d", egressV4.Load())
	deadline := time.Now().Add(3 * time.Second) // the log is handed over by a goroutine
	for !logs.has(want) {
		if time.Now().After(deadline) {
			t.Fatalf("no log line says %q; got %q", want, logs.lines)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !logs.has("egress") {
		t.Errorf("the line does not say what it is about: %q", logs.lines)
	}
}

// Our own adapter must never be the answer, even when it has the best default
// route: that is the loop.
func TestStartEgressNeverPicksTheAdapterItIsTold(t *testing.T) {
	routes := defaultRoutesOrSkip(t)
	e, err := startEgress(netip.MustParseAddr("10.77.8.9"))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	chosen := egressV4.Load()

	// Tell it that the adapter it chose is "ours": it has to move off it, or
	// fail, when there is no other.
	var luid uint64
	for _, r := range routes {
		if r.IfIndex == chosen {
			luid = r.LUID
		}
	}
	e.setOurLUID(luid)
	if err := e.refresh(); err == nil && egressV4.Load() == chosen {
		t.Error("the adapter that was declared ours was chosen again")
	}
}
