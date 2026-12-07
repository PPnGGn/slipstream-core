//go:build windows

package winvpn

import (
	"testing"

	"github.com/tailscale/wf"
)

// The rules cannot be put into the system without administrator rights (the
// Windows Filtering Platform does not even open for an ordinary user), and these
// tests do not make real rules on the PC of whoever runs them as one. What is
// checked here is the translation of the plan; what the system does with the
// rules is checked by hand, see docs/windows.md.

// A rule of the plan in both families becomes two rules, one for each layer.
func TestToWFRulesMakesOneRulePerLayer(t *testing.T) {
	both, err := toWFRules(fwRule{Name: "x", V4: true, V6: true, Action: fwBlock, Weight: 3}, 1, "app")
	if err != nil {
		t.Fatal(err)
	}
	if len(both) != 2 || both[0].Layer == both[1].Layer || both[0].ID == both[1].ID {
		t.Errorf("rules = %+v, want two rules in different layers with different ids", both)
	}
	one, err := toWFRules(fwRule{Name: "y", V6: true, Action: fwPermit, Hard: true, Weight: 3}, 1, "app")
	if err != nil {
		t.Fatal(err)
	}
	if len(one) != 1 || one[0].Layer != wf.LayerALEAuthConnectV6 || one[0].Action != wf.ActionPermit || !one[0].HardAction {
		t.Errorf("rules = %+v", one)
	}
}

// Every rule of every plan translates, and the conditions are the ones the plan
// says: a rule that lost a condition on the way would match more than it should,
// and a block that matches everything cuts the PC off.
func TestToWFRulesKeepsTheConditions(t *testing.T) {
	const luid = 4242
	var checked int
	for _, opts := range []FirewallOptions{{}, {KillSwitch: true, IPv6: true, LanBypass: true}} {
		for _, r := range planFirewall(opts) {
			rules, err := toWFRules(r, luid, "app")
			if err != nil {
				t.Fatalf("rule %q: %v", r.Name, err)
			}
			for _, wr := range rules {
				checked++
				want := len(r.Protos) + len(r.RemoteNets)
				for _, b := range []bool{r.OwnProcess, r.Loopback, r.Tunnel, r.LocalPort != 0, r.RemotePort != 0} {
					if b {
						want++
					}
				}
				if len(wr.Conditions) != want {
					t.Errorf("rule %q: %d conditions, the plan asks for %d", r.Name, len(wr.Conditions), want)
				}
				if wr.Weight != r.Weight || wr.Sublayer != firewallSublayer {
					t.Errorf("rule %q: weight %d in sublayer %v", r.Name, wr.Weight, wr.Sublayer)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("nothing was checked")
	}
}

// ICMP has to sit at the outbound transport layer: ALE auth connect is the
// moment a program connects, and a ping never does.
func TestToWFRulesPutsICMPAtTheTransportLayer(t *testing.T) {
	rules := planFirewall(FirewallOptions{LanBypass: true})
	for name, wantLayers := range map[string][]wf.LayerID{
		"permit loopback ICMP":   {wf.LayerOutboundTransportV4, wf.LayerOutboundTransportV6},
		"permit the tunnel ICMP": {wf.LayerOutboundTransportV4, wf.LayerOutboundTransportV6},
		"permit LAN ICMP":        {wf.LayerOutboundTransportV4},
		"block ICMP":             {wf.LayerOutboundTransportV4},
		"block ICMPv6":           {wf.LayerOutboundTransportV6},
	} {
		got, err := toWFRules(mustOne(t, rules, name), 1, "app")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != len(wantLayers) {
			t.Fatalf("%s: %d rules, want %d", name, len(got), len(wantLayers))
		}
		for i, wantLayer := range wantLayers {
			if got[i].Layer != wantLayer {
				t.Errorf("%s[%d]: layer %v, want %v", name, i, got[i].Layer, wantLayer)
			}
		}
	}
}

func TestToWFRulesPutsTheTunnelAdapterIntoTheCondition(t *testing.T) {
	rules, err := toWFRules(fwRule{Name: "t", V4: true, Tunnel: true, Action: fwPermit}, 777, "app")
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range rules[0].Conditions {
		if c.Field == wf.FieldIPLocalInterface {
			found = true
			if v, ok := c.Value.(uint64); !ok || v != 777 {
				t.Errorf("the adapter condition holds %v (%T), want the LUID 777 as uint64", c.Value, c.Value)
			}
		}
	}
	if !found {
		t.Error("no condition on the local interface")
	}
}

// Without the rights the start fails with a message that says what to do, and
// leaves nothing behind.
func TestEnableFirewallWithoutAdministratorRightsFails(t *testing.T) {
	skipIfElevated(t)
	fw, err := enableFirewall(12345, FirewallOptions{KillSwitch: true})
	if err == nil {
		_ = fw.Close()
		t.Fatal("rules were put into the system without administrator rights")
	}
	if fw != nil {
		t.Error("a firewall came back with the error")
	}
	if err := (*firewall)(nil).Close(); err != nil {
		t.Errorf("Close of no firewall: %v", err)
	}
}
