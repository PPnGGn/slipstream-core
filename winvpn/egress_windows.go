//go:build windows

package winvpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	slipcore "slipstream-core/core"
)

// The loop that has to be prevented. With the tunnel up, every packet of the PC
// goes into the adapter and from there into xray, which sends it to the server
// through a socket of its own. If that socket also leaves through the adapter
// (the routes say that everything does), its packets come back into xray, and so
// on. So the sockets of the core are tied to the physical adapter that leads to
// the internet, and the routes of the tunnel do not apply to them.
//
// The tie is a socket option, IP_UNICAST_IF (IPV6_UNICAST_IF for IPv6): the
// system sends what the socket sends through that interface and no other. xray
// calls a function of ours on every socket it opens before it uses it
// (internet.RegisterDialerController), and so does the resolver below.

const (
	// Both are 31 in the headers of Windows; they differ in how the value is
	// written (see htonl).
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

var (
	// The interface indices the controller ties sockets to; 0 means "none": outside
	// a tunnel the sockets are left as they are.
	egressV4 atomic.Uint32
	egressV6 atomic.Uint32

	registerOnce sync.Once
	registerErr  error

	// activeEgressResolver holds the currently running tunnel's egressResolver,
	// or nil when no tunnel is up. Installing net.DefaultResolver once via
	// resolverOnce avoids racing writes to the process-global variable while
	// concurrent goroutines resolve hostnames.
	resolverOnce         sync.Once
	activeEgressResolver atomic.Pointer[egressResolver]
)

func installDelegatingResolver() {
	resolverOnce.Do(func() {
		fallback := &net.Dialer{Timeout: 5 * time.Second}
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				if r := activeEgressResolver.Load(); r != nil {
					return r.dial(ctx, network, address)
				}
				return fallback.DialContext(ctx, network, address)
			},
		}
	})
}

// registerController hands controlEgress to xray. There is no way to take it
// back, so it is done once per process, and controlEgress itself does nothing
// while no tunnel runs.
func registerController() error {
	registerOnce.Do(func() { registerErr = internet.RegisterDialerController(controlEgress) })
	if registerErr != nil {
		return fmt.Errorf("register the socket controller: %w", registerErr)
	}
	return nil
}

// controlEgress ties a socket that is about to be used to the physical adapter.
// It is called with the address the socket is going to talk to.
//
// A socket that needs a tie and cannot get one is refused: let out, it would go
// through the tunnel, and the connection of the tunnel to its server would run
// into itself. A refused connection is the lesser evil. A dual-stack socket
// (network "tcp", "udp") takes both options, and one of them is enough.
func controlEgress(network, address string, c syscall.RawConn) error {
	v4, v6 := egressV4.Load(), egressV6.Load()
	if v4 == 0 && v6 == 0 {
		return nil // no tunnel: nothing to keep out of it
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
			return nil // a program on this PC: no adapter leads there
		}
	}

	plan, err := planUnicast(network, address, v4, v6)
	if err != nil {
		return fmt.Errorf("%v: not letting the socket into the tunnel", err)
	}
	var setErr error
	err = c.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if plan.V4 != 0 {
			if e := windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf, int(htonl(plan.V4))); e != nil {
				setErr = fmt.Errorf("IP_UNICAST_IF: %w", e)
				return
			}
		}
		if plan.V6 != 0 {
			if e := windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, int(plan.V6)); e != nil {
				setErr = fmt.Errorf("IPV6_UNICAST_IF: %w", e)
			}
		}
	})
	if err != nil {
		return err
	}
	if setErr != nil {
		return fmt.Errorf("a %s socket to %s cannot be tied to the physical adapter (%v): not letting it into the tunnel", network, address, setErr)
	}
	return nil
}

// readDefaultRoutes reads the default routes of one address family out of the
// routing table, each with the metric of its route and of its adapter.
func readDefaultRoutes(family winipcfg.AddressFamily) ([]routeEntry, error) {
	rows, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return nil, fmt.Errorf("read the routing table: %w", err)
	}
	var out []routeEntry
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.PrefixLength != 0 || r.Loopback {
			continue
		}
		entry := routeEntry{LUID: uint64(r.InterfaceLUID), IfIndex: r.InterfaceIndex, RouteMetric: r.Metric}
		if iface, err := r.InterfaceLUID.Interface(); err == nil {
			entry.Down = iface.OperStatus != winipcfg.IfOperStatusUp
			entry.TunnelType = uint32(iface.TunnelType)
		} else {
			entry.Down = true
		}
		if ipif, err := r.InterfaceLUID.IPInterface(family); err == nil {
			entry.IfMetric = ipif.Metric
		}
		out = append(out, entry)
	}
	return out, nil
}

var errNoNetwork = errors.New("the PC has no route to the internet: connect to a network first")

// egressResolver looks names up for the core while the tunnel is up. The system
// asks the DNS Client service of Windows, a process of its own that the socket
// options of the core do not reach: its queries would go into the tunnel, to
// xray, which needs the very address that is being asked for. So the core
// resolves by itself, with Go's resolver, and sends the queries to the DNS
// servers of the physical adapter through sockets tied to it.
type egressResolver struct {
	servers atomic.Pointer[[]netip.Addr]
	next    atomic.Uint32
}

func (r *egressResolver) set(servers []netip.Addr) { r.servers.Store(&servers) }

// dial is the Dial of the resolver. It is asked for the address of a server the
// system knows of, which is not what it wants: it connects to one of its own,
// and a retry (the resolver tries the next "server") gets the next one.
func (r *egressResolver) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	p := r.servers.Load()
	if p == nil || len(*p) == 0 {
		return nil, errNoNetwork
	}
	servers := *p
	s := servers[int(r.next.Add(1)-1)%len(servers)]

	proto := "udp"
	if strings.HasPrefix(network, "tcp") {
		proto = "tcp"
	}
	family := "4"
	if s.Is6() {
		family = "6"
	}
	d := net.Dialer{Timeout: 5 * time.Second, Control: controlEgress}
	return d.DialContext(ctx, proto+family, net.JoinHostPort(s.String(), "53"))
}

// egress is the whole of it for the length of a tunnel: it picks the adapter,
// puts the resolver in place, and follows the routing table, so that when the PC
// moves from Wi-Fi to a cable the sockets are tied to the new adapter and the
// tunnel need not be taken down: its connections break and are made again, now
// through the new adapter.
type egress struct {
	tunnelDNS netip.Addr
	ours      atomic.Uint64 // the LUID of the tunnel's adapter, once there is one
	res       egressResolver

	cb        *winipcfg.RouteChangeCallback
	kick      chan struct{}
	done      chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// startEgress picks the adapter and puts everything in place. It must run before
// the tunnel's adapter exists and before xray starts, or a socket may be opened
// that is not tied. It fails when the PC has no way to the internet.
func startEgress(tunnelDNS netip.Addr) (*egress, error) {
	if err := registerController(); err != nil {
		return nil, err
	}
	e := &egress{tunnelDNS: tunnelDNS, kick: make(chan struct{}, 1), done: make(chan struct{})}
	if err := e.refresh(); err != nil {
		return nil, err
	}
	installDelegatingResolver()
	activeEgressResolver.Store(&e.res)

	cb, err := winipcfg.RegisterRouteChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) {
		select {
		case e.kick <- struct{}{}:
		default: // one is waiting already
		}
	})
	if err != nil {
		e.Close()
		return nil, fmt.Errorf("watch the routing table: %w", err)
	}
	e.cb = cb
	e.wg.Add(1)
	go e.watch()
	return e, nil
}

// setOurLUID tells the egress which adapter is the tunnel's, so that it never
// chooses it, and chooses again.
func (e *egress) setOurLUID(luid uint64) {
	e.ours.Store(luid)
	_ = e.refresh()
}

// refresh chooses the adapter again from the routing table now. When there is
// none (the network is down for a moment) the choice stays as it was: the
// sockets of the core fail, which is what a PC with no network does, and they
// work again when the network is back and this runs again.
func (e *egress) refresh() error {
	ours := e.ours.Load()
	best := func(family winipcfg.AddressFamily) (routeEntry, bool) {
		routes, err := readDefaultRoutes(family)
		if err != nil {
			return routeEntry{}, false
		}
		return pickEgress(routes, ours)
	}
	r4, ok4 := best(windows.AF_INET)
	r6, ok6 := best(windows.AF_INET6)
	if !ok4 && !ok6 {
		return errNoNetwork
	}

	var idx4, idx6 uint32
	var dns []netip.Addr
	if ok4 {
		idx4 = r4.IfIndex
		if servers, err := winipcfg.LUID(r4.LUID).DNS(); err == nil {
			dns = append(dns, servers...)
		}
	}
	if ok6 {
		idx6 = r6.IfIndex
		if servers, err := winipcfg.LUID(r6.LUID).DNS(); err == nil {
			dns = append(dns, servers...)
		}
	}
	prev4, prev6 := egressV4.Swap(idx4), egressV6.Swap(idx6)
	e.res.set(pickDNS(dns, e.tunnelDNS, publicDNS4))
	if idx4 != prev4 || idx6 != prev6 {
		slipcore.LogInfo(fmt.Sprintf("egress: the core's own sockets leave through %s, %s",
			describeEgress("IPv4", r4, ok4), describeEgress("IPv6", r6, ok6)), "winvpn")
	}
	return nil
}

// describeEgress names the adapter of one family for the log: the number, and
// the name Windows shows for it, since a number alone says nothing to a person.
func describeEgress(family string, r routeEntry, ok bool) string {
	if !ok {
		return family + " none"
	}
	name := "?"
	if row, err := winipcfg.LUID(r.LUID).Interface(); err == nil {
		name = row.Alias()
	}
	return fmt.Sprintf("%s interface %d (%s)", family, r.IfIndex, name)
}

// watch chooses again when the routing table changes. A change comes as a burst
// of notifications, so it waits a moment for the end of it.
func (e *egress) watch() {
	defer e.wg.Done()
	for {
		select {
		case <-e.done:
			return
		case <-e.kick:
		}
		select {
		case <-e.done:
			return
		case <-time.After(300 * time.Millisecond):
		}
		_ = e.refresh()
	}
}

// Close ends the watching, unties the sockets and gives the resolver back. Safe
// to call twice.
func (e *egress) Close() {
	e.closeOnce.Do(func() {
		if e.cb != nil {
			_ = e.cb.Unregister()
		}
		close(e.done)
		e.wg.Wait()
		egressV4.Store(0)
		egressV6.Store(0)
		activeEgressResolver.CompareAndSwap(&e.res, nil)
	})
}
