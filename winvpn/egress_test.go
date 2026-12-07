package winvpn

import (
	"net/netip"
	"testing"

	slipcore "slipstream-core/core"
)

// The core's own sockets (the connection to the server, DNS) must not enter the
// tunnel it is the other end of, or every packet goes round forever. They are
// tied to the physical adapter that leads to the internet. Which adapter that
// is, is read from the routing table, and it is the default route with the best
// metric that is not our own adapter: the table has our adapter's routes in it as
// soon as the tunnel is up, and asking "which way to the internet" then would
// answer with the tunnel itself.
func TestPickEgressTakesTheBestDefaultRoute(t *testing.T) {
	routes := []routeEntry{
		{LUID: 1, IfIndex: 11, PrefixLen: 24, RouteMetric: 0, IfMetric: 0}, // a local network, not a way out
		{LUID: 2, IfIndex: 12, PrefixLen: 0, RouteMetric: 0, IfMetric: 50}, // Wi-Fi
		{LUID: 3, IfIndex: 13, PrefixLen: 0, RouteMetric: 0, IfMetric: 25}, // Ethernet: lower is better
	}
	got, ok := pickEgress(routes, 0)
	if !ok || got.IfIndex != 13 {
		t.Errorf("pickEgress = %+v, %v; want the Ethernet default route", got, ok)
	}
}

func TestPickEgressAddsTheMetricOfTheRouteAndOfTheInterface(t *testing.T) {
	routes := []routeEntry{
		{LUID: 2, IfIndex: 12, PrefixLen: 0, RouteMetric: 0, IfMetric: 50},
		{LUID: 3, IfIndex: 13, PrefixLen: 0, RouteMetric: 100, IfMetric: 5}, // 105 against 50
	}
	if got, _ := pickEgress(routes, 0); got.IfIndex != 12 {
		t.Errorf("picked interface %d, want 12 (the sum is what counts)", got.IfIndex)
	}
}

func TestPickEgressSkipsOurOwnAdapter(t *testing.T) {
	const ours = 99
	routes := []routeEntry{
		{LUID: ours, IfIndex: 20, PrefixLen: 0, RouteMetric: 0, IfMetric: 0}, // best on paper
		{LUID: 2, IfIndex: 12, PrefixLen: 0, RouteMetric: 0, IfMetric: 50},
	}
	got, ok := pickEgress(routes, ours)
	if !ok || got.IfIndex != 12 {
		t.Errorf("pickEgress = %+v, %v; want the physical adapter, not ours", got, ok)
	}
}

func TestPickEgressWithNoWayOut(t *testing.T) {
	if _, ok := pickEgress(nil, 0); ok {
		t.Error("an empty table has a way out")
	}
	only := []routeEntry{{LUID: 99, IfIndex: 20, PrefixLen: 0}, {LUID: 1, IfIndex: 11, PrefixLen: 24}}
	if got, ok := pickEgress(only, 99); ok {
		t.Errorf("picked %+v: nothing but our own adapter and a local network", got)
	}
}

func TestPickEgressTieKeepsTheFirst(t *testing.T) {
	routes := []routeEntry{
		{LUID: 2, IfIndex: 12, PrefixLen: 0, IfMetric: 10},
		{LUID: 3, IfIndex: 13, PrefixLen: 0, IfMetric: 10},
	}
	for range 5 { // the choice does not wobble
		if got, _ := pickEgress(routes, 0); got.IfIndex != 12 {
			t.Fatalf("picked %d, want 12", got.IfIndex)
		}
	}
}

func TestPickEgressSkipsDownAdaptersAndTransitionTunnels(t *testing.T) {
	routes := []routeEntry{
		{LUID: 1, IfIndex: 10, PrefixLen: 0, IfMetric: 1, Down: true},
		{LUID: 2, IfIndex: 11, PrefixLen: 0, IfMetric: 2, TunnelType: tunnelTypeTeredo},
		{LUID: 3, IfIndex: 12, PrefixLen: 0, IfMetric: 3, TunnelType: tunnelTypeISATAP},
		{LUID: 4, IfIndex: 13, PrefixLen: 0, IfMetric: 4, TunnelType: tunnelType6to4},
		{LUID: 5, IfIndex: 14, PrefixLen: 0, IfMetric: 5, TunnelType: tunnelTypeIPHTTPS},
		{LUID: 6, IfIndex: 15, PrefixLen: 0, IfMetric: 50},
	}
	got, ok := pickEgress(routes, 0)
	if !ok || got.IfIndex != 15 {
		t.Errorf("pickEgress = %+v, %v; want interface 15 (the real up adapter)", got, ok)
	}
	if _, ok := pickEgress(routes[:5], 0); ok {
		t.Error("pickEgress chose a down or transition-tunnel adapter when no real adapter was up")
	}
}

// IP_UNICAST_IF takes the index of the interface in network byte order, which is
// not what every other option wants: IPV6_UNICAST_IF takes it as it is.
func TestIPv4InterfaceOptionIsInNetworkByteOrder(t *testing.T) {
	for _, tc := range []struct{ index, want uint32 }{
		{1, 0x01000000},
		{12, 0x0c000000},
		{0x01020304, 0x04030201},
	} {
		if got := htonl(tc.index); got != tc.want {
			t.Errorf("htonl(%#x) = %#x, want %#x", tc.index, got, tc.want)
		}
	}
}

// The core's own lookups (the name of the server) go to the DNS servers of the
// physical adapter, never to the tunnel's, which would answer through the very
// connection that is being made.
func TestPickDNSLeavesOnlyServersThatCanBeReached(t *testing.T) {
	tunnelDNS := netip.MustParseAddr("10.5.6.7")
	fallback := []netip.Addr{netip.MustParseAddr("1.1.1.1")}

	got := pickDNS([]netip.Addr{
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("10.5.6.7"),             // the tunnel's
		netip.MustParseAddr("192.168.1.1"),          // twice
		netip.MustParseAddr("127.0.0.1"),            // a local cache: no way to it through an adapter
		netip.MustParseAddr("0.0.0.0"),              // nothing
		netip.MustParseAddr("fe80::1"),              // link-local: needs a zone to be dialed
		netip.MustParseAddr("224.0.0.251"),          // multicast
		netip.MustParseAddr("2001:4860:4860::8888"), // a real IPv6 server
	}, tunnelDNS, fallback)

	want := []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("2001:4860:4860::8888")}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("pickDNS = %v, want %v", got, want)
	}
}

func TestPickDNSFallsBackWhenNothingIsLeft(t *testing.T) {
	fallback := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	got := pickDNS([]netip.Addr{netip.MustParseAddr("10.5.6.7")}, netip.MustParseAddr("10.5.6.7"), fallback)
	if len(got) != 2 || got[0] != fallback[0] {
		t.Errorf("pickDNS = %v, want the fallback", got)
	}
}

// --- the plan of the adapter ---------------------------------------------------

func testNetwork() slipcore.TunnelNetwork {
	return slipcore.TunnelNetwork{
		Address4: "10.77.8.5", Prefix4: 24, Mask4: "255.255.255.0", DNS4: "10.77.8.9",
		Address6: "fd12:3456:789a:bcde:1:2:3:4", Prefix6: 64, MTU: 1500,
	}
}

func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func samePrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The routes of the tunnel are two halves instead of one default route: they
// are more specific than 0.0.0.0/0, so they win without touching the route of
// the router, and when the service dies the adapter goes and the halves with it.
func TestPlanTunnelIPv4Only(t *testing.T) {
	plan, err := planTunnel(testNetwork(), TunOptions{HijackDNS: true})
	if err != nil {
		t.Fatalf("planTunnel: %v", err)
	}
	if plan.Addr4 != netip.MustParsePrefix("10.77.8.5/24") {
		t.Errorf("Addr4 = %v", plan.Addr4)
	}
	if plan.Addr6.IsValid() {
		t.Errorf("Addr6 = %v: without IPv6 the adapter has no IPv6 address", plan.Addr6)
	}
	if !samePrefixes(plan.Routes, prefixes("0.0.0.0/1", "128.0.0.0/1")) {
		t.Errorf("routes = %v, want the two IPv4 halves", plan.Routes)
	}
	if len(plan.DNS4) != 1 || plan.DNS4[0] != netip.MustParseAddr("10.77.8.9") || len(plan.DNS6) != 0 {
		t.Errorf("DNS = %v / %v, want the address inside the tunnel", plan.DNS4, plan.DNS6)
	}
	if plan.MTU != 1500 {
		t.Errorf("MTU = %d", plan.MTU)
	}
}

func TestPlanTunnelWithIPv6(t *testing.T) {
	plan, err := planTunnel(testNetwork(), TunOptions{IPv6: true, HijackDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Addr6 != netip.MustParsePrefix("fd12:3456:789a:bcde:1:2:3:4/64") {
		t.Errorf("Addr6 = %v", plan.Addr6)
	}
	want := prefixes("0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1")
	if !samePrefixes(plan.Routes, want) {
		t.Errorf("routes = %v, want %v", plan.Routes, want)
	}
}

// Without the hijack the config answers no DNS of its own: the system asks a
// public resolver, through the tunnel, as on Android.
func TestPlanTunnelWithoutHijackUsesAPublicResolver(t *testing.T) {
	plan, err := planTunnel(testNetwork(), TunOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.DNS4) == 0 {
		t.Fatal("no DNS at all")
	}
	for _, d := range plan.DNS4 {
		if d == netip.MustParseAddr("10.77.8.9") {
			t.Errorf("DNS %v: the tunnel's own address, which nobody answers", d)
		}
		if !d.Is4() || d.IsPrivate() {
			t.Errorf("DNS %v is not a public IPv4 resolver", d)
		}
	}

	withV6, err := planTunnel(testNetwork(), TunOptions{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(withV6.DNS6) == 0 {
		t.Error("no IPv6 resolver for an adapter with IPv6")
	}
}

func TestPlanTunnelRefusesANetworkThatDoesNotParse(t *testing.T) {
	bad := testNetwork()
	bad.Address4 = "not an address"
	if _, err := planTunnel(bad, TunOptions{}); err == nil {
		t.Error("a bad IPv4 address was accepted")
	}
	bad = testNetwork()
	bad.Address6 = "nope"
	if _, err := planTunnel(bad, TunOptions{IPv6: true}); err == nil {
		t.Error("a bad IPv6 address was accepted")
	}
	// The IPv6 address is not looked at when IPv6 is off.
	if _, err := planTunnel(bad, TunOptions{IPv6: false}); err != nil {
		t.Errorf("planTunnel with IPv6 off complained about the IPv6 address: %v", err)
	}
}
