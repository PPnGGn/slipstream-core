package winvpn

import "net/netip"

// This file decides which firewall rules a tunnel gets. It is the part of the
// firewall that needs no Windows: a list of rules, in plain Go. Putting them into
// the Windows Filtering Platform is firewall_windows.go.
//
// WFP runs the rules of a sublayer on every outgoing connection, the highest
// weight first, and the first that matches decides. So the weights are the whole
// design: what must always get through is above, the guards are below it, the
// blocks that catch the rest are at the bottom.

// FirewallOptions are the user's choices that shape the rules.
type FirewallOptions struct {
	KillSwitch bool // block everything that does not go through the tunnel
	IPv6       bool // the tunnel carries IPv6; if not, IPv6 is blocked outside it
	LanBypass  bool // the local network stays reachable, outside the tunnel
}

type fwAction uint8

const (
	fwPermit fwAction = iota
	fwBlock
)

const (
	protoTCP uint8 = 6
	protoUDP uint8 = 17
)

// The weights, from first to last.
const (
	wService   = 15 // the core's own connections: they carry the tunnel itself
	wLoopback  = 14
	wTunnel    = 13 // everything on the tunnel's adapter
	wDNS       = 12 // the DNS guard: below the three above, so they are not caught by it
	wException = 11 // what the blocks below must not catch: DHCP
	wLAN       = 10
	wBlockV6   = 5
	wBlockAll  = 1 // the kill switch: last
)

// fwRule is one rule. A rule is in the IPv4 layer, the IPv6 layer or both (V4,
// V6). Its conditions are all ANDed, except that several Protos, or several
// RemoteNets, are alternatives.
type fwRule struct {
	Name   string
	Weight uint64
	Action fwAction
	// Hard: no rule of another sublayer (the Windows Firewall, say) can turn this
	// permit into a block.
	Hard   bool
	V4, V6 bool

	OwnProcess bool // the connection is made by this program (the service)
	Loopback   bool // the connection stays on this PC
	Tunnel     bool // the connection leaves through the tunnel's adapter

	Protos     []uint8        // the protocol is one of these
	LocalPort  uint16         // 0 for any
	RemotePort uint16         // 0 for any
	RemoteNets []netip.Prefix // the remote address is in one of these
}

var (
	lanNets4 = prefixList("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32")
	lanNets6 = prefixList("fc00::/7", "fe80::/10", "ff00::/8")
)

func prefixList(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// planFirewall makes the rules of a tunnel.
//
//   - Always: the core's own connections, loopback and the tunnel adapter get
//     through, and DNS (port 53, UDP and TCP) may go nowhere else. Windows asks
//     the DNS servers of all its adapters at once (smart multi-homed name
//     resolution), so without the guard the provider's DNS hears every name, the
//     tunnel or not. Both families, or the guard has a hole.
//   - DHCP always gets through, or the lease of the physical adapter runs out.
//   - LAN bypass: the private, link-local and multicast networks get through
//     outside the tunnel (IPv6 ones only if IPv6 is on).
//   - IPv6 off: IPv6 is blocked outside the tunnel, which has no IPv6 route, so
//     that programs fall back to IPv4 at once instead of leaving by the physical
//     adapter.
//   - Kill switch: everything else is blocked outside the tunnel.
//
// planGuard makes the rules of the persistent guard: the smallest set that holds
// the traffic when the service is not running. It is put into the system in a
// sublayer of its own, with the PERSISTENT flag, so a crash of the service (or a
// reboot) does not take it down with the dynamic rules of the session.
//
// It is the same last line as the kill switch, and it knows nothing of the
// choices of the user: DHCP keeps the lease of the physical adapter, the service
// itself may connect (that is how the tunnel comes back), everything else is
// blocked, both families. A permit here would be a hole that outlives the
// service, so there are no others.
func planGuard() []fwRule {
	return []fwRule{
		{Name: "guard: permit the service", Weight: wService, Action: fwPermit, Hard: true, V4: true, V6: true, OwnProcess: true},
		{Name: "guard: permit DHCP IPv4", Weight: wException, Action: fwPermit, Hard: true, V4: true, Protos: []uint8{protoUDP}, LocalPort: 68, RemotePort: 67},
		{Name: "guard: permit DHCP IPv6", Weight: wException, Action: fwPermit, Hard: true, V6: true, Protos: []uint8{protoUDP}, LocalPort: 546, RemotePort: 547},
		{Name: "guard: block everything else", Weight: wBlockAll, Action: fwBlock, V4: true, V6: true},
	}
}

func planFirewall(opts FirewallOptions) []fwRule {
	rules := []fwRule{
		{Name: "permit the service", Weight: wService, Action: fwPermit, Hard: true, V4: true, V6: true, OwnProcess: true},
		{Name: "permit loopback", Weight: wLoopback, Action: fwPermit, V4: true, V6: true, Loopback: true},
		{Name: "permit the tunnel", Weight: wTunnel, Action: fwPermit, V4: true, V6: true, Tunnel: true},
		{Name: "block DNS", Weight: wDNS, Action: fwBlock, V4: true, V6: true, Protos: []uint8{protoUDP, protoTCP}, RemotePort: 53},
		{Name: "permit DHCP IPv4", Weight: wException, Action: fwPermit, Hard: true, V4: true, Protos: []uint8{protoUDP}, LocalPort: 68, RemotePort: 67},
		{Name: "permit DHCP IPv6", Weight: wException, Action: fwPermit, Hard: true, V6: true, Protos: []uint8{protoUDP}, LocalPort: 546, RemotePort: 547},
	}
	if opts.LanBypass {
		rules = append(rules, fwRule{Name: "permit LAN IPv4", Weight: wLAN, Action: fwPermit, V4: true, RemoteNets: lanNets4})
		if opts.IPv6 {
			rules = append(rules, fwRule{Name: "permit LAN IPv6", Weight: wLAN, Action: fwPermit, V6: true, RemoteNets: lanNets6})
		}
	}
	if !opts.IPv6 {
		rules = append(rules, fwRule{Name: "block IPv6", Weight: wBlockV6, Action: fwBlock, V6: true})
	}
	if opts.KillSwitch {
		rules = append(rules, fwRule{Name: "block everything else", Weight: wBlockAll, Action: fwBlock, V4: true, V6: true})
	}
	return rules
}
