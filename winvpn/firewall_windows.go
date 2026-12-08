//go:build windows

package winvpn

import (
	"errors"
	"fmt"
	"os"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// firewallSublayer is the sublayer all our rules live in. A sublayer is a lane
// of the Windows Filtering Platform with a weight of its own; ours is the
// heaviest, so it is asked first. The GUID is fixed: one tunnel, one sublayer.
var firewallSublayer = wf.SublayerID(windows.GUID{
	Data1: 0x7a1d3c52, Data2: 0x91be, Data3: 0x4f08,
	Data4: [8]byte{0xb3, 0x6d, 0x0e, 0x4a, 0x58, 0xc2, 0x77, 0x19},
})

// firewall is the set of rules of one tunnel, in the Windows Filtering Platform.
//
// The session that holds them is DYNAMIC: the rules last as long as the session,
// and the system itself removes them when the session closes or the process ends,
// however it ends (killed from the task manager, crashed, power cut). That is the
// whole safety of a kill switch: a block that outlived its program would leave
// the PC without internet until somebody found it. These rules cannot.
//
// The ids of the rules are kept: a reconnect brings a new adapter with a new
// LUID, and the tunnel permit has to move to it without the blocks coming down
// in between (see setTunnelLUID).
type firewall struct {
	sess  *wf.Session
	appID string
	// opts are the rules of the plan this session was made from. A reconnect
	// that asks for other rules rebuilds the session instead of keeping them.
	opts  FirewallOptions
	added []addedRule
}

// addedRule is one rule of planFirewall as it went into the system: the plan it
// came from and the ids of the filters it became (one per family).
type addedRule struct {
	rule fwRule
	ids  []wf.RuleID
}

// enableFirewall puts the rules planFirewall makes into the system. tunnelLUID is
// the adapter of the tunnel, the one "permit the tunnel" lets everything through.
// It needs administrator rights (the service has them), and the Base Filtering
// Engine service running. It is all or nothing: on any failure the rules added so
// far go with the closed session.
func enableFirewall(tunnelLUID uint64, opts FirewallOptions) (*firewall, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("find our own program: %w", err)
	}
	appID, err := wf.AppID(exe)
	if err != nil {
		return nil, fmt.Errorf("identify our own program to the firewall: %w", err)
	}

	sess, err := wf.New(&wf.Options{
		Name:        "Slipstream VPN",
		Description: "Rules of the Slipstream tunnel; they are removed when the service stops",
		Dynamic:     true,
	})
	if err != nil {
		return nil, fmt.Errorf("open the Windows Filtering Platform (needs administrator rights, and the Base Filtering Engine service): %w", err)
	}
	fw := &firewall{sess: sess, appID: appID, opts: opts}

	if err := sess.AddSublayer(&wf.Sublayer{ID: firewallSublayer, Name: "Slipstream VPN", Weight: 0xffff}); err != nil {
		_ = fw.Close()
		return nil, fmt.Errorf("add the firewall sublayer: %w", err)
	}
	for _, r := range planFirewall(opts) {
		rules, err := toWFRules(r, tunnelLUID, appID)
		if err != nil {
			_ = fw.Close()
			return nil, err
		}
		var ids []wf.RuleID
		for _, wr := range rules {
			if err := sess.AddRule(wr); err != nil {
				_ = fw.Close()
				return nil, fmt.Errorf("add the rule %q: %w", wr.Name, err)
			}
			ids = append(ids, wr.ID)
		}
		fw.added = append(fw.added, addedRule{rule: r, ids: ids})
	}
	return fw, nil
}

// setTunnelLUID moves the "permit the tunnel" rules to a new adapter. The new
// permit is added before the old one is removed, so the traffic of the tunnel is
// never cut and the blocks of the session are never lifted in between: a
// reconnect of a held tunnel goes through here.
func (f *firewall) setTunnelLUID(tunnelLUID uint64) error {
	if f == nil || f.sess == nil {
		return errors.New("firewall session is closed")
	}
	for i := range f.added {
		if !f.added[i].rule.Tunnel {
			continue
		}
		rules, err := toWFRules(f.added[i].rule, tunnelLUID, f.appID)
		if err != nil {
			return err
		}
		var ids []wf.RuleID
		for _, wr := range rules {
			if err := f.sess.AddRule(wr); err != nil {
				for _, id := range ids {
					_ = f.sess.DeleteRule(id)
				}
				return fmt.Errorf("move the tunnel permit to the new adapter: %w", err)
			}
			ids = append(ids, wr.ID)
		}
		for _, id := range f.added[i].ids {
			_ = f.sess.DeleteRule(id)
		}
		f.added[i].ids = ids
	}
	return nil
}

// Close removes every rule: closing the dynamic session does it.
func (f *firewall) Close() error {
	if f == nil || f.sess == nil {
		return nil
	}
	err := f.sess.Close()
	f.sess = nil
	f.added = nil
	return err
}

// toWFRules turns one rule of the plan into the rules of the library with ids
// made now, which is what a dynamic session needs: nothing will look them up
// again.
func toWFRules(r fwRule, tunnelLUID uint64, appID string) ([]*wf.Rule, error) {
	return toWFRulesWithID(r, tunnelLUID, appID, func() (wf.RuleID, error) {
		id, err := windows.GenerateGUID()
		return wf.RuleID(id), err
	})
}

// toWFRulesWithID is toWFRules with a source of ids. The persistent guard needs
// fixed ones: a start after a crash must meet the rules that are already in the
// system, not add a second set beside them.
//
// A layer is where in the path of a connection a rule runs; "ALE auth connect"
// is the moment a program connects (or sends its first packet of a flow), with
// the program and the user known.
func toWFRulesWithID(r fwRule, tunnelLUID uint64, appID string, nextID func() (wf.RuleID, error)) ([]*wf.Rule, error) {
	var conds []*wf.Match
	if r.OwnProcess {
		conds = append(conds, &wf.Match{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID})
	}
	if r.Loopback {
		conds = append(conds, &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback})
	}
	if r.Tunnel {
		conds = append(conds, &wf.Match{Field: wf.FieldIPLocalInterface, Op: wf.MatchTypeEqual, Value: tunnelLUID})
	}
	for _, p := range r.Protos {
		conds = append(conds, &wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProto(p)})
	}
	if r.LocalPort != 0 {
		conds = append(conds, &wf.Match{Field: wf.FieldIPLocalPort, Op: wf.MatchTypeEqual, Value: r.LocalPort})
	}
	if r.RemotePort != 0 {
		conds = append(conds, &wf.Match{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: r.RemotePort})
	}
	for _, n := range r.RemoteNets {
		conds = append(conds, &wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: n})
	}

	action := wf.ActionPermit
	if r.Action == fwBlock {
		action = wf.ActionBlock
	}

	// A rule at ALE auth connect sees a connection once, with the program
	// known; a rule at the outbound transport layer sees every packet, and is
	// the only place where a protocol without connections, ICMP, can be stopped.
	var layers []wf.LayerID
	if r.V4 {
		if r.Transport {
			layers = append(layers, wf.LayerOutboundTransportV4)
		} else {
			layers = append(layers, wf.LayerALEAuthConnectV4)
		}
	}
	if r.V6 {
		if r.Transport {
			layers = append(layers, wf.LayerOutboundTransportV6)
		} else {
			layers = append(layers, wf.LayerALEAuthConnectV6)
		}
	}

	var out []*wf.Rule
	for _, layer := range layers {
		id, err := nextID()
		if err != nil {
			return nil, fmt.Errorf("make a rule id: %w", err)
		}
		out = append(out, &wf.Rule{
			ID:         id,
			Name:       "Slipstream: " + r.Name,
			Layer:      layer,
			Sublayer:   firewallSublayer,
			Weight:     r.Weight,
			Conditions: conds,
			Action:     action,
			HardAction: r.Hard,
		})
	}
	return out, nil
}
