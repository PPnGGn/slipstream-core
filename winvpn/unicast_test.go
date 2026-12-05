package winvpn

import "testing"

// What the core's own socket is told to use depends on where it is going, not on
// the name of its network. Go calls a socket made for "udp" or "tcp" on the
// wildcard address "udp6"/"tcp6" when it passes it to the controller (the socket
// is IPv6 with the IPv4 half switched on), so a controller that reads "6" as "an
// IPv6 socket" ties it to the IPv6 adapter only, and the packets it sends to an
// IPv4 server leave through the tunnel: the loop this whole mechanism is for.
func TestPlanUnicast(t *testing.T) {
	const eth, other = 15, 13 // Ethernet, and what the IPv6 table happened to answer
	tests := []struct {
		name        string
		network     string
		address     string
		v4, v6      uint32
		want        unicastPlan
		wantRefusal bool
	}{
		{"dual-stack socket to an IPv4 server", "udp6", "1.1.1.1:53", eth, other, unicastPlan{V4: eth, V6: eth}, false},
		{"the same with no IPv6 way out at all", "udp6", "1.1.1.1:53", eth, 0, unicastPlan{V4: eth, V6: eth}, false},
		{"IPv4 server written as an IPv4-mapped address", "tcp6", "[::ffff:1.1.1.1]:443", eth, other, unicastPlan{V4: eth, V6: eth}, false},
		{"dual-stack socket to an IPv6 server", "udp6", "[2606:4700:4700::1111]:53", eth, other, unicastPlan{V6: other}, false},
		{"plain IPv4 socket", "tcp4", "1.1.1.1:443", eth, other, unicastPlan{V4: eth}, false},
		{"plain IPv6 socket", "tcp6", "[2606:4700:4700::1111]:443", eth, other, unicastPlan{V6: other}, false},

		// A socket that cannot be tied is not let out.
		{"IPv4 server and no IPv4 way out", "udp6", "1.1.1.1:53", 0, other, unicastPlan{}, true},
		{"IPv6 server and no IPv6 way out", "udp6", "[2606:4700:4700::1111]:53", eth, 0, unicastPlan{}, true},
		{"IPv4 socket and no IPv4 way out", "tcp4", "1.1.1.1:443", 0, other, unicastPlan{}, true},

		// An address that is not an IP: the network says what it can.
		{"unknown server, dual-stack: both ways out", "udp6", "example.com:53", eth, other, unicastPlan{V4: eth, V6: other}, false},
		{"unknown server, IPv4 socket", "tcp4", "example.com:80", eth, other, unicastPlan{V4: eth}, false},
		{"unknown server, nothing to tie to", "udp6", "example.com:53", 0, 0, unicastPlan{}, true},
	}
	for _, tc := range tests {
		got, err := planUnicast(tc.network, tc.address, tc.v4, tc.v6)
		if (err != nil) != tc.wantRefusal {
			t.Errorf("%s: error %v, want refusal %t", tc.name, err, tc.wantRefusal)
			continue
		}
		if err == nil && got != tc.want {
			t.Errorf("%s: plan %+v, want %+v", tc.name, got, tc.want)
		}
	}
}
