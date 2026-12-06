package winvpn

import (
	"net/netip"
	"testing"
)

// The firewall of the tunnel is a list of rules that the Windows Filtering
// Platform runs, highest weight first, on every outgoing connection. What the
// list contains depends on three choices of the user, and this file pins down
// what each of them does. The list is made by a function that knows nothing of
// Windows (planFirewall), so it is tested here; putting it into the system is
// firewall_windows.go.

func rulesNamed(rules []fwRule, name string) []fwRule {
	var out []fwRule
	for _, r := range rules {
		if r.Name == name {
			out = append(out, r)
		}
	}
	return out
}

func mustOne(t *testing.T, rules []fwRule, name string) fwRule {
	t.Helper()
	got := rulesNamed(rules, name)
	if len(got) != 1 {
		t.Fatalf("%d rules named %q, want 1; all: %v", len(got), name, names(rules))
	}
	return got[0]
}

func names(rules []fwRule) []string {
	var out []string
	for _, r := range rules {
		out = append(out, r.Name)
	}
	return out
}

func hasProto(r fwRule, p uint8) bool {
	for _, x := range r.Protos {
		if x == p {
			return true
		}
	}
	return false
}

// Whatever the user chose, the tunnel keeps the DNS of the PC from leaking: a
// query on port 53 may leave only through the tunnel adapter (or from the core
// itself, or to a program on this PC). Windows asks the DNS servers of every
// adapter at once, and the one of the provider would be told every name.
func TestPlanAlwaysGuardsDNS(t *testing.T) {
	for _, opts := range []FirewallOptions{
		{},
		{IPv6: true},
		{KillSwitch: true, LanBypass: true},
		{KillSwitch: true, IPv6: true, LanBypass: true},
	} {
		rules := planFirewall(opts)
		dns := mustOne(t, rules, "block DNS")
		if dns.Action != fwBlock || dns.RemotePort != 53 || !dns.V4 || !dns.V6 {
			t.Errorf("%+v: DNS rule = %+v, want a block of port 53 in both families", opts, dns)
		}
		if !hasProto(dns, protoUDP) || !hasProto(dns, protoTCP) {
			t.Errorf("%+v: DNS rule protocols %v, want UDP and TCP (a big answer comes over TCP)", opts, dns.Protos)
		}
	}
}

func TestPlanAlwaysLetsTheServiceLoopbackAndTunnelThrough(t *testing.T) {
	rules := planFirewall(FirewallOptions{})
	own := mustOne(t, rules, "permit the service")
	if own.Action != fwPermit || !own.OwnProcess || !own.Hard || !own.V4 || !own.V6 {
		t.Errorf("own process rule = %+v", own)
	}
	loop := mustOne(t, rules, "permit loopback")
	if loop.Action != fwPermit || !loop.Loopback || !loop.V4 || !loop.V6 {
		t.Errorf("loopback rule = %+v", loop)
	}
	tun := mustOne(t, rules, "permit the tunnel")
	if tun.Action != fwPermit || !tun.Tunnel || !tun.V4 || !tun.V6 {
		t.Errorf("tunnel rule = %+v", tun)
	}
}

// Without the kill switch and with IPv6 on, nothing but DNS is held back: the
// rest of the PC's traffic is the tunnel's business (its routes), as before.
func TestPlanWithoutKillSwitchBlocksNothingElse(t *testing.T) {
	rules := planFirewall(FirewallOptions{IPv6: true})
	for _, r := range rules {
		if r.Action == fwBlock && r.Name != "block DNS" {
			t.Errorf("rule %q blocks, though neither the kill switch nor IPv6 off was asked for", r.Name)
		}
	}
}

// The kill switch closes everything that does not go through the tunnel. The
// rule is the last one: every exception outranks it.
func TestPlanKillSwitchBlocksTheRest(t *testing.T) {
	rules := planFirewall(FirewallOptions{KillSwitch: true, IPv6: true})
	all := mustOne(t, rules, "block everything else")
	if all.Action != fwBlock || !all.V4 || !all.V6 {
		t.Errorf("kill switch rule = %+v, want a block in both families", all)
	}
	for _, r := range rules {
		if r.Name != all.Name && r.Weight <= all.Weight {
			t.Errorf("rule %q (weight %d) does not outrank the kill switch (weight %d)", r.Name, r.Weight, all.Weight)
		}
	}
}

func TestPlanWithoutKillSwitchHasNoBlockAll(t *testing.T) {
	if got := rulesNamed(planFirewall(FirewallOptions{IPv6: true, LanBypass: true}), "block everything else"); len(got) != 0 {
		t.Errorf("a block-all without the kill switch: %v", got)
	}
}

// With IPv6 off the adapter has no IPv6 route, so an IPv6 connection would take
// the physical adapter and bypass the tunnel. It is stopped, and the programs
// fall back to IPv4 at once (as on Android, where the family is blocked).
func TestPlanWithIPv6OffBlocksIPv6(t *testing.T) {
	rules := planFirewall(FirewallOptions{})
	v6 := mustOne(t, rules, "block IPv6")
	if v6.Action != fwBlock || v6.V4 || !v6.V6 {
		t.Errorf("IPv6 rule = %+v, want a block in the IPv6 layer only", v6)
	}
	if got := rulesNamed(planFirewall(FirewallOptions{IPv6: true}), "block IPv6"); len(got) != 0 {
		t.Errorf("IPv6 is on, yet it is blocked: %v", got)
	}
}

func TestPlanLANBypassPermitsPrivateNetworks(t *testing.T) {
	rules := planFirewall(FirewallOptions{KillSwitch: true, IPv6: true, LanBypass: true})
	v4 := mustOne(t, rules, "permit LAN IPv4")
	if v4.Action != fwPermit || !v4.V4 || v4.V6 {
		t.Errorf("LAN IPv4 rule = %+v", v4)
	}
	for _, want := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"} {
		if !hasPrefix(v4.RemoteNets, want) {
			t.Errorf("LAN IPv4 networks %v lack %s", v4.RemoteNets, want)
		}
	}
	v6 := mustOne(t, rules, "permit LAN IPv6")
	if v6.V4 || !v6.V6 {
		t.Errorf("LAN IPv6 rule = %+v", v6)
	}
	for _, want := range []string{"fc00::/7", "fe80::/10", "ff00::/8"} {
		if !hasPrefix(v6.RemoteNets, want) {
			t.Errorf("LAN IPv6 networks %v lack %s", v6.RemoteNets, want)
		}
	}
}

// IPv6 off means off: not even for the local network.
func TestPlanLANBypassHasNoIPv6WhenIPv6IsOff(t *testing.T) {
	rules := planFirewall(FirewallOptions{KillSwitch: true, LanBypass: true})
	if got := rulesNamed(rules, "permit LAN IPv6"); len(got) != 0 {
		t.Errorf("IPv6 is off, yet the local IPv6 networks are permitted: %v", got)
	}
	if got := rulesNamed(rules, "permit LAN IPv4"); len(got) != 1 {
		t.Errorf("the IPv4 local networks are missing: %v", names(rules))
	}
}

func TestPlanWithoutLANBypassHasNoLANRules(t *testing.T) {
	rules := planFirewall(FirewallOptions{KillSwitch: true, IPv6: true})
	for _, r := range rules {
		if len(r.RemoteNets) > 0 {
			t.Errorf("rule %q names networks, but the local network was not asked for", r.Name)
		}
	}
}

// DHCP renews the lease of the physical adapter. With the kill switch closed on
// everything but the tunnel the lease would run out and the PC would lose its
// network for good, and so would the tunnel.
func TestPlanKeepsDHCPAlive(t *testing.T) {
	rules := planFirewall(FirewallOptions{KillSwitch: true})
	d4 := mustOne(t, rules, "permit DHCP IPv4")
	if d4.Action != fwPermit || d4.LocalPort != 68 || d4.RemotePort != 67 || !hasProto(d4, protoUDP) || !d4.V4 || d4.V6 {
		t.Errorf("DHCP IPv4 rule = %+v", d4)
	}
	d6 := mustOne(t, rules, "permit DHCP IPv6")
	if d6.LocalPort != 546 || d6.RemotePort != 547 || !hasProto(d6, protoUDP) || d6.V4 || !d6.V6 {
		t.Errorf("DHCP IPv6 rule = %+v", d6)
	}
}

// The order is the point. The first rule that matches decides, so: the core's
// own connections come first (they carry the tunnel itself), then loopback and
// the tunnel adapter, then the DNS guard, which must not catch what came
// before; the exceptions to the blocks (DHCP, local network) next; the blocks
// last.
func TestPlanOrder(t *testing.T) {
	rules := planFirewall(FirewallOptions{KillSwitch: true, IPv6: false, LanBypass: true})
	w := func(name string) uint64 { return mustOne(t, rules, name).Weight }

	chain := []string{"permit the service", "permit loopback", "permit the tunnel", "block DNS", "permit DHCP IPv4", "permit LAN IPv4", "block IPv6", "block everything else"}
	for i := 0; i+1 < len(chain); i++ {
		if w(chain[i]) <= w(chain[i+1]) {
			t.Errorf("%q (weight %d) must outrank %q (weight %d)", chain[i], w(chain[i]), chain[i+1], w(chain[i+1]))
		}
	}
	if w("permit DHCP IPv6") != w("permit DHCP IPv4") {
		t.Error("the two DHCP rules are one decision and must weigh the same")
	}
}

// A rule matches a connection only if it names its layer; one that names neither
// would be dead, and one that names networks of one family only cannot sit in the
// layer of the other.
func TestPlanRulesAreWellFormed(t *testing.T) {
	for _, opts := range []FirewallOptions{{}, {KillSwitch: true, IPv6: true, LanBypass: true}, {KillSwitch: true, LanBypass: true}} {
		seen := map[string]bool{}
		for _, r := range planFirewall(opts) {
			if r.Name == "" || seen[r.Name] {
				t.Errorf("%+v: rule name %q is empty or repeated", opts, r.Name)
			}
			seen[r.Name] = true
			if !r.V4 && !r.V6 {
				t.Errorf("%+v: rule %q is in no layer", opts, r.Name)
			}
			for _, n := range r.RemoteNets {
				if n.Addr().Is4() && (r.V6 || !r.V4) || n.Addr().Is6() && (r.V4 || !r.V6) {
					t.Errorf("%+v: rule %q has network %v in the wrong layer", opts, r.Name, n)
				}
			}
		}
	}
}

// The guard is what holds the traffic when the service is not running, so it
// has to close everything on its own: the service itself may connect (to bring
// the tunnel back) and DHCP may renew the lease of the physical adapter, and
// nothing else.
func TestPlanGuardHoldsEverythingButTheServiceAndDHCP(t *testing.T) {
	rules := planGuard()
	all := mustOne(t, rules, "guard: block everything else")
	if all.Action != fwBlock || !all.V4 || !all.V6 {
		t.Errorf("guard block = %+v, want a block in both families", all)
	}
	svc := mustOne(t, rules, "guard: permit the service")
	if svc.Action != fwPermit || !svc.OwnProcess || !svc.Hard || !svc.V4 || !svc.V6 {
		t.Errorf("guard service permit = %+v", svc)
	}
	d4 := mustOne(t, rules, "guard: permit DHCP IPv4")
	if d4.Action != fwPermit || d4.LocalPort != 68 || d4.RemotePort != 67 || !hasProto(d4, protoUDP) || !d4.V4 || d4.V6 {
		t.Errorf("guard DHCP IPv4 = %+v", d4)
	}
	d6 := mustOne(t, rules, "guard: permit DHCP IPv6")
	if d6.LocalPort != 546 || d6.RemotePort != 547 || !hasProto(d6, protoUDP) || d6.V4 || !d6.V6 {
		t.Errorf("guard DHCP IPv6 = %+v", d6)
	}
	for _, r := range rules {
		if r.Name != all.Name && r.Weight <= all.Weight {
			t.Errorf("rule %q (weight %d) does not outrank the guard block (weight %d)", r.Name, r.Weight, all.Weight)
		}
	}
}

// Nothing beyond the service and DHCP may get out while the guard is the only
// thing left: a permit here would be a hole that outlives the service.
func TestPlanGuardPermitsOnlyTheServiceAndDHCP(t *testing.T) {
	for _, r := range planGuard() {
		if r.Action != fwPermit {
			continue
		}
		switch r.Name {
		case "guard: permit the service", "guard: permit DHCP IPv4", "guard: permit DHCP IPv6":
		default:
			t.Errorf("the guard permits %q: %+v", r.Name, r)
		}
	}
}

// The guard does not follow the choices of the user: it is the last line of
// defence, and it closes both families whatever IPv6 or LAN bypass were set to.
func TestPlanGuardAlwaysBlocksBothFamilies(t *testing.T) {
	rules := planGuard()
	all := mustOne(t, rules, "guard: block everything else")
	if !all.V4 || !all.V6 {
		t.Errorf("guard block = %+v, want both families", all)
	}
	for _, r := range rules {
		if len(r.RemoteNets) != 0 || r.Tunnel || r.Loopback {
			t.Errorf("the guard depends on a user choice: %+v", r)
		}
	}
}

func hasPrefix(list []netip.Prefix, s string) bool {
	want := netip.MustParsePrefix(s)
	for _, p := range list {
		if p == want {
			return true
		}
	}
	return false
}
