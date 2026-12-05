package winvpn

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// unicastPlan is the interface index each socket option is given; 0 means the
// option is left alone.
type unicastPlan struct {
	V4 uint32 // IP_UNICAST_IF
	V6 uint32 // IPV6_UNICAST_IF
}

// planUnicast decides what a socket of the core is tied to. network and address
// are what the controller of the dialer is given: the network of the socket as
// Go names it and the address of the server it is going to.
//
// Where the socket is going decides, not what its network is called. A socket
// that Go makes for "udp" or "tcp" on the wildcard address (the UDP socket xray
// opens, then sends from) is an IPv6 socket with the IPv4 half switched on, and
// Go shows the controller the name "udp6" for it. Reading "6" as "IPv6 traffic"
// ties it to the IPv6 adapter alone, and what it sends to an IPv4 server goes
// out by the routing table: into the tunnel, whose side the server is on. For an
// IPv4 server both options name the adapter of the IPv4 way out; the index of an
// interface is the same for both families.
//
// A socket that has nothing to be tied to is refused: let out, it would go
// through the tunnel.
func planUnicast(network, address string, v4, v6 uint32) (unicastPlan, error) {
	ip, known := destinationIP(address)
	ipv4Only := strings.HasSuffix(network, "4")

	var plan unicastPlan
	switch {
	case known && ip.Is4():
		if v4 == 0 {
			return unicastPlan{}, fmt.Errorf("no IPv4 way out to tie a socket to %s", address)
		}
		plan.V4 = v4
		if !ipv4Only {
			plan.V6 = v4 // the IPv4 half of a dual-stack socket
		}
	case known:
		if v6 == 0 {
			return unicastPlan{}, fmt.Errorf("no IPv6 way out to tie a socket to %s", address)
		}
		plan.V6 = v6
	default:
		// The address is not an IP (a name): tie it as far as the network says.
		plan.V4 = v4
		if !ipv4Only {
			plan.V6 = v6
		}
		if plan == (unicastPlan{}) {
			return unicastPlan{}, fmt.Errorf("no way out to tie a %s socket to %s", network, address)
		}
	}
	return plan, nil
}

// destinationIP is the IP address of "host:port", an IPv4-mapped one as IPv4.
func destinationIP(address string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}
