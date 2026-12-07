//go:build windows

package winvpn

import (
	"errors"
	"strings"
	"testing"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// fakeWFP keeps filters the way the firewall does: a sublayer or a provider
// that something still points at cannot be deleted.
type fakeWFP struct {
	rules              map[wf.RuleID]*wf.Rule
	sublayer, provider bool
	listErr            error
	listNothing        bool // a listing that comes back empty although rules are there
}

func (f *fakeWFP) DeleteRule(id wf.RuleID) error {
	if _, ok := f.rules[id]; !ok {
		return fwpFilterNotFound
	}
	delete(f.rules, id)
	return nil
}

func (f *fakeWFP) DeleteSublayer(id wf.SublayerID) error {
	if !f.sublayer || id != guardSublayer {
		return fwpSublayerNotFound
	}
	for _, r := range f.rules {
		if r.Sublayer == id {
			return fwpInUse
		}
	}
	f.sublayer = false
	return nil
}

func (f *fakeWFP) DeleteProvider(id wf.ProviderID) error {
	if !f.provider || id != guardProvider {
		return fwpProviderNotFound
	}
	if f.sublayer {
		return fwpInUse
	}
	for _, r := range f.rules {
		if r.Provider == id {
			return fwpInUse
		}
	}
	f.provider = false
	return nil
}

func (f *fakeWFP) Rules() ([]*wf.Rule, error) {
	if f.listErr != nil || f.listNothing {
		return nil, f.listErr
	}
	var out []*wf.Rule
	for _, r := range f.rules {
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeWFP) empty() bool { return len(f.rules) == 0 && !f.sublayer && !f.provider }

// installedGuard is the firewall after installGuard.
func installedGuard(t *testing.T, ipv6 bool) *fakeWFP {
	t.Helper()
	rules, err := guardRuleSet(ipv6, `\device\x\slipstream-service.exe`)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeWFP{rules: map[wf.RuleID]*wf.Rule{}, sublayer: true, provider: true}
	for _, r := range rules {
		f.rules[r.ID] = r
	}
	// Somebody else's rule, which a release must leave alone.
	f.rules[wf.RuleID{Data1: 1}] = &wf.Rule{ID: wf.RuleID{Data1: 1}, Name: "not ours"}
	return f
}

func assertOnlyForeignLeft(t *testing.T, f *fakeWFP) {
	t.Helper()
	if _, ok := f.rules[wf.RuleID{Data1: 1}]; !ok {
		t.Error("a rule of somebody else was removed")
	}
	delete(f.rules, wf.RuleID{Data1: 1})
	if !f.empty() {
		t.Errorf("left behind: %d rules, sublayer %t, provider %t", len(f.rules), f.sublayer, f.provider)
	}
}

// The ids of the guard's rules are fixed, so a release has no need to find them
// first. Relying on a search left the rules in place, and then neither the
// sublayer nor the provider could be deleted: "referenced by other objects".
func TestReleaseGuardDoesNotNeedTheRulesListed(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for name, f := range map[string]*fakeWFP{
			"empty listing":   installedGuard(t, ipv6),
			"failing listing": installedGuard(t, ipv6),
		} {
			if name == "empty listing" {
				f.listNothing = true
			} else {
				f.listErr = errors.New("unknown field")
			}
			if err := releaseGuardFrom(f, theGuard()); err != nil {
				t.Fatalf("%s, ipv6 %t: %v", name, ipv6, err)
			}
			assertOnlyForeignLeft(t, f)
		}
	}
}

// Another version of the service may have left a rule with an id of its own.
func TestReleaseGuardTakesRulesItHasNoIDFor(t *testing.T) {
	f := installedGuard(t, false)
	old := wf.RuleID{Data1: 2}
	f.rules[old] = &wf.Rule{ID: old, Name: "an older rule", Sublayer: guardSublayer, Provider: guardProvider}
	if err := releaseGuardFrom(f, theGuard()); err != nil {
		t.Fatal(err)
	}
	assertOnlyForeignLeft(t, f)
}

func TestReleaseGuardWithNothingThereIsFine(t *testing.T) {
	f := installedGuard(t, false)
	for i := 0; i < 2; i++ {
		if err := releaseGuardFrom(f, theGuard()); err != nil {
			t.Fatalf("release %d: %v", i+1, err)
		}
	}
}

func TestReleaseGuardSaysWhatItCouldNotRemove(t *testing.T) {
	f := installedGuard(t, false)
	old := wf.RuleID{Data1: 2}
	f.rules[old] = &wf.Rule{ID: old, Sublayer: guardSublayer, Provider: guardProvider}
	f.listNothing = true

	err := releaseGuardFrom(f, theGuard())
	if !errors.Is(err, fwpInUse) {
		t.Fatalf("err = %v, want in use", err)
	}
	if !strings.Contains(err.Error(), "sublayer") || !strings.Contains(err.Error(), "provider") {
		t.Errorf("the message names no object: %v", err)
	}
}

// The same against the firewall of this PC; it needs administrator rights and
// is skipped without them. It changes nothing that lasts and blocks nothing:
// the objects have ids of their own, the rules only permit, and the session is
// dynamic, so they go with the test whatever happens to it.
func TestReleaseGuardAgainstTheRealFirewall(t *testing.T) {
	sess, err := wf.New(&wf.Options{Name: "Slipstream VPN test", Dynamic: true})
	if err != nil {
		t.Skipf("needs administrator rights: %v", err)
	}
	defer sess.Close()

	newGUID := func() windows.GUID {
		id, err := windows.GenerateGUID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	for _, knowsTheIDs := range []bool{true, false} {
		set := guardObjects{provider: wf.ProviderID(newGUID()), sublayer: wf.SublayerID(newGUID())}
		if err := sess.AddProvider(&wf.Provider{ID: set.provider, Name: "Slipstream VPN test"}); err != nil {
			t.Fatal(err)
		}
		if err := sess.AddSublayer(&wf.Sublayer{ID: set.sublayer, Name: "Slipstream VPN test", Provider: set.provider, Weight: 1}); err != nil {
			t.Fatal(err)
		}
		for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerOutboundTransportV4} {
			id := wf.RuleID(newGUID())
			err := sess.AddRule(&wf.Rule{
				ID: id, Name: "Slipstream test", Layer: layer, Sublayer: set.sublayer, Provider: set.provider, Weight: 1,
				Conditions: []*wf.Match{{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: uint16(9)}},
				Action:     wf.ActionPermit,
			})
			if err != nil {
				t.Fatal(err)
			}
			if knowsTheIDs {
				set.rules = append(set.rules, id)
			}
		}

		listed, listErr := sess.Rules()
		t.Logf("ids known %t: the listing has %d filters, err %v", knowsTheIDs, len(listed), listErr)
		if err := releaseGuardFrom(sess, set); err != nil {
			t.Fatalf("ids known %t: %v", knowsTheIDs, err)
		}
		if err := releaseGuardFrom(sess, set); err != nil {
			t.Fatalf("ids known %t, a second time: %v", knowsTheIDs, err)
		}
	}
}
