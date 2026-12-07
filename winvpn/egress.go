package winvpn

import (
	"fmt"
	"math/bits"
	"net/netip"

	slipcore "slipstream-core/core"
)

// This file is the part of the TUN mode that needs no Windows: the decisions.
// The calls that carry them out are in tun_windows.go and egress_windows.go.

// IANA / Windows TunnelType values (MIB_IF_ROW2.TunnelType) for IPv6-over-IPv4
// transition pseudo-interfaces. They are not real ways out for the core's
// sockets: tying an IPv6 socket to one encapsulates packets in IPv4 sent by the
// system, which either loops into our tunnel or is dropped by the kill switch,
// and Teredo often sits in the table on an IPv4-only PC with nowhere to lead.
const (
	tunnelType6to4    = 11
	tunnelTypeISATAP  = 13
	tunnelTypeTeredo  = 14
	tunnelTypeIPHTTPS = 15
)

func isTransitionTunnel(tunnelType uint32) bool {
	switch tunnelType {
	case tunnelType6to4, tunnelTypeISATAP, tunnelTypeTeredo, tunnelTypeIPHTTPS:
		return true
	default:
		return false
	}
}

// routeEntry is one row of the routing table, as far as the choice of the way
// out cares.
type routeEntry struct {
	LUID        uint64 // the adapter the route leaves through
	IfIndex     uint32
	PrefixLen   int // 0 for a default route
	RouteMetric uint32
	IfMetric    uint32 // the metric of the adapter itself: Windows adds it to the route's
	Down        bool   // the adapter is not operationally up
	TunnelType  uint32 // MIB_IF_ROW2.TunnelType, 0 for an ordinary adapter
}

// pickEgress chooses the adapter the core's own sockets are tied to: the one
// the best default route leaves through, "best" being the lowest metric of the
// route plus that of its adapter, which is how Windows itself chooses. exclude
// is our own adapter: its routes are in the table once the tunnel is up, and it
// must never be the answer. Disconnected adapters and IPv6 transition tunnels
// (Teredo, ISATAP, 6to4, IP-HTTPS) are skipped.
func pickEgress(routes []routeEntry, exclude uint64) (routeEntry, bool) {
	var best routeEntry
	found := false
	for _, r := range routes {
		if r.PrefixLen != 0 || r.Down || isTransitionTunnel(r.TunnelType) || (exclude != 0 && r.LUID == exclude) {
			continue
		}
		if !found || r.RouteMetric+r.IfMetric < best.RouteMetric+best.IfMetric {
			best, found = r, true
		}
	}
	return best, found
}

// htonl turns a number into network byte order, big-endian, which is how
// IP_UNICAST_IF wants the index of the interface (and the one socket option
// IPV6_UNICAST_IF does not: it takes the number as it is). Windows runs on
// little-endian processors only.
func htonl(v uint32) uint32 { return bits.ReverseBytes32(v) }

// pickDNS leaves, of the DNS servers of the physical adapter, those the core
// can ask through a socket tied to that adapter: not the tunnel's own (its
// answer would come through the connection being made), not the local ones
// (loopback, link-local, which need a zone, the unspecified address, multicast),
// each once and in the order given. With nothing left it returns fallback.
func pickDNS(servers []netip.Addr, tunnelDNS netip.Addr, fallback []netip.Addr) []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, s := range servers {
		s = s.Unmap()
		switch {
		case !s.IsValid(), s.IsUnspecified(), s.IsLoopback(), s.IsLinkLocalUnicast(), s.IsMulticast():
			continue
		case s == tunnelDNS, seen[s]:
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}

// Public resolvers for a tunnel whose config answers no DNS of its own.
var (
	publicDNS4 = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	publicDNS6 = []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111"), netip.MustParseAddr("2001:4860:4860::8888")}
)

// tunPlan is what the adapter of a session is given.
type tunPlan struct {
	Addr4  netip.Prefix
	Addr6  netip.Prefix // invalid without IPv6
	DNS4   []netip.Addr
	DNS6   []netip.Addr
	Routes []netip.Prefix
	MTU    int
}

// planTunnel turns the network the core drew for the session (core.TunnelNetwork)
// and the options into what is set on the adapter.
//
// The routes are two halves of the address space instead of one default route.
// A half is more specific than 0.0.0.0/0, so it wins without touching the
// default route of the router: the physical adapter keeps its own, and when the
// service is killed the adapter goes with its routes and the PC has its internet
// back. The route of a local network on the physical adapter (192.168.1.0/24) is
// more specific still, so the local network stays reachable.
//
// Without IPv6 the adapter has no IPv6 address and no IPv6 route. That alone does
// not keep IPv6 traffic out of the PC's way out: the firewall rules do (W4).
func planTunnel(n slipcore.TunnelNetwork, opts TunOptions) (tunPlan, error) {
	a4, err := netip.ParseAddr(n.Address4)
	if err != nil || !a4.Is4() {
		return tunPlan{}, fmt.Errorf("the tunnel's IPv4 address %q: %v", n.Address4, err)
	}
	dns4, err := netip.ParseAddr(n.DNS4)
	if err != nil || !dns4.Is4() {
		return tunPlan{}, fmt.Errorf("the tunnel's DNS address %q: %v", n.DNS4, err)
	}
	plan := tunPlan{
		Addr4:  netip.PrefixFrom(a4, n.Prefix4),
		Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")},
		MTU:    n.MTU,
	}

	if opts.HijackDNS {
		plan.DNS4 = []netip.Addr{dns4}
	} else {
		plan.DNS4 = publicDNS4
	}

	if opts.IPv6 {
		a6, err := netip.ParseAddr(n.Address6)
		if err != nil || !a6.Is6() {
			return tunPlan{}, fmt.Errorf("the tunnel's IPv6 address %q: %v", n.Address6, err)
		}
		plan.Addr6 = netip.PrefixFrom(a6, n.Prefix6)
		plan.Routes = append(plan.Routes, netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"))
		if !opts.HijackDNS {
			plan.DNS6 = publicDNS6
		}
	}
	return plan, nil
}
