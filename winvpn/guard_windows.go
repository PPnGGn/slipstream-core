//go:build windows

package winvpn

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"sync"
	"syscall"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// The errors of the Windows Filtering Platform (FWP_E_*). They are codes of
// their own: windows.ERROR_NOT_FOUND and its like never match them.
const (
	fwpFilterNotFound   = syscall.Errno(0x80320003)
	fwpProviderNotFound = syscall.Errno(0x80320005)
	fwpSublayerNotFound = syscall.Errno(0x80320007)
	fwpNotFound         = syscall.Errno(0x80320008)
	fwpAlreadyExists    = syscall.Errno(0x80320009)
	fwpInUse            = syscall.Errno(0x8032000A)
)

// notThere says that what was to be deleted does not exist.
func notThere(err error) bool {
	return errors.Is(err, fwpFilterNotFound) || errors.Is(err, fwpProviderNotFound) ||
		errors.Is(err, fwpSublayerNotFound) || errors.Is(err, fwpNotFound) ||
		errors.Is(err, windows.ERROR_NOT_FOUND)
}

// alreadyThere says that what was to be added is in the system.
func alreadyThere(err error) bool {
	return errors.Is(err, fwpAlreadyExists) || errors.Is(err, windows.ERROR_ALREADY_EXISTS)
}

// guardObjects names what a release removes.
type guardObjects struct {
	provider wf.ProviderID
	sublayer wf.SublayerID
	rules    []wf.RuleID // every id a rule of the guard can have
}

func (g guardObjects) owns(r *wf.Rule) bool {
	return r.Sublayer == g.sublayer || r.Provider == g.provider
}

// theGuard is the guard of this service, cached once since the plan is static.
var theGuard = sync.OnceValue(func() guardObjects {
	set := guardObjects{provider: guardProvider, sublayer: guardSublayer}
	seen := map[wf.RuleID]bool{}
	for _, ipv6 := range []bool{false, true} {
		// No program is named: only the ids are wanted, and they do not depend
		// on it. The plan is fixed, so building it cannot fail here.
		rules, err := guardRuleSet(ipv6, "")
		if err != nil {
			continue
		}
		for _, r := range rules {
			if !seen[r.ID] {
				seen[r.ID] = true
				set.rules = append(set.rules, r.ID)
			}
		}
	}
	return set
})

// guardRuleSet is the guard as filters: the rules of planGuard, one per layer,
// with ids that are the same every time (guardRuleID).
func guardRuleSet(ipv6 bool, appID string) ([]*wf.Rule, error) {
	var out []*wf.Rule
	for _, r := range planGuard(ipv6) {
		layer := 0
		rules, err := toWFRulesWithID(r, 0, appID, func() (wf.RuleID, error) {
			id := guardRuleID(r.Name, layer)
			layer++
			return id, nil
		})
		if err != nil {
			return nil, err
		}
		for _, wr := range rules {
			wr.Sublayer, wr.Provider, wr.Persistent = guardSublayer, guardProvider, true
			out = append(out, wr)
		}
	}
	return out, nil
}

// guardFirewall is what a release needs of the firewall (*wf.Session).
type guardFirewall interface {
	Rules() ([]*wf.Rule, error)
	DeleteRule(wf.RuleID) error
	DeleteSublayer(wf.SublayerID) error
	DeleteProvider(wf.ProviderID) error
}

// The guard is the part of the kill switch that survives the service.
//
// The rules of a running session live in a DYNAMIC WFP session: they are the
// right thing for a session (a program that dies must not leave the PC cut off),
// but they vanish with the process, and a service that crashes would let the
// real traffic out until the service manager starts it again. So a protected
// tunnel also puts a small PERSISTENT set into a sublayer of its own: the
// service and DHCP may pass, everything else is blocked. It is installed while
// the tunnel runs and removed by Stop; a crash leaves it exactly as it is, and
// the next start of the service restores the tunnel under it.
//
// A persistent rule outlives a reboot too, so there is a way out that does not
// need the service: ReleaseKillSwitch (the `release` command) removes it.
var (
	guardProvider = wf.ProviderID(windows.GUID{
		Data1: 0x2c9d7e41, Data2: 0x6b3a, Data3: 0x4f52,
		Data4: [8]byte{0x8a, 0x1f, 0x93, 0x6e, 0x2d, 0x55, 0x0c, 0x74},
	})
	guardSublayer = wf.SublayerID(windows.GUID{
		Data1: 0x2c9d7e42, Data2: 0x6b3a, Data3: 0x4f52,
		Data4: [8]byte{0x8a, 0x1f, 0x93, 0x6e, 0x2d, 0x55, 0x0c, 0x74},
	})
)

// guardSublayerWeight puts the guard below the dynamic sublayer of the session,
// which is the heaviest: while the session runs, its rules decide; the guard is
// asked only when they are gone.
const guardSublayerWeight uint16 = 0xfffe

// guard is the open persistent session of the guard. Closing it leaves the rules
// in the system; only releaseGuard takes them down.
type guard struct{ sess *wf.Session }

func (g *guard) Close() error {
	if g == nil || g.sess == nil {
		return nil
	}
	err := g.sess.Close()
	g.sess = nil
	return err
}

// guardRuleID names the filter of the rule called name for the i-th layer it
// needs. The id is made from the name, not from its place in the plan, so a
// version of the service that adds a rule gets an id of its own instead of
// taking the id of a rule that means something else: a start after a crash
// meets the rules that are already there instead of adding a second set beside
// them, and a rule that moved gets its old copy removed.
func guardRuleID(name string, i int) wf.RuleID {
	sum := sha256.Sum256([]byte("slipstream guard\x00" + name + "\x00" + strconv.Itoa(i)))
	guid := windows.GUID{
		Data1: binary.LittleEndian.Uint32(sum[0:4]),
		Data2: binary.LittleEndian.Uint16(sum[4:6]),
		Data3: binary.LittleEndian.Uint16(sum[6:8]),
	}
	copy(guid.Data4[:], sum[8:16])
	return wf.RuleID(guid)
}

// installGuard puts the persistent guard into the system, or adopts the one an
// earlier run left (adopted reports whether a guard was already present). It is
// safe to call when the guard is already there: the provider, the sublayer and
// the rules are found by their fixed ids, and only what is missing is added.
// Nothing is removed before the new rules are in, so the traffic is never let
// out in between.
func installGuard(opts TunOptions) (g *guard, adopted bool, err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, false, fmt.Errorf("find our own program: %w", err)
	}
	appID, err := wf.AppID(exe)
	if err != nil {
		return nil, false, fmt.Errorf("identify our own program to the firewall: %w", err)
	}

	sess, err := wf.New(&wf.Options{
		Name:        "Slipstream VPN guard",
		Description: "Holds the traffic while the Slipstream service is not running; removed by Stop or by `slipstream-service release`",
		Dynamic:     false,
	})
	if err != nil {
		return nil, false, fmt.Errorf("open the Windows Filtering Platform for the guard (needs administrator rights): %w", err)
	}
	g = &guard{sess: sess}

	providers, err := sess.Providers()
	if err != nil {
		_ = g.Close()
		return nil, false, fmt.Errorf("read the providers of the firewall: %w", err)
	}
	haveProvider := false
	for _, p := range providers {
		if p.ID == guardProvider {
			haveProvider = true
		}
	}
	if !haveProvider {
		err := sess.AddProvider(&wf.Provider{
			ID:          guardProvider,
			Name:        "Slipstream VPN guard",
			Description: "Holds the traffic while the Slipstream service is not running",
			Persistent:  true,
		})
		if err != nil && !alreadyThere(err) {
			_ = g.Close()
			return nil, false, fmt.Errorf("add the guard provider: %w", err)
		}
	}

	sublayers, err := sess.Sublayers()
	if err != nil {
		_ = g.Close()
		return nil, false, fmt.Errorf("read the sublayers of the firewall: %w", err)
	}
	haveSublayer := false
	for _, sl := range sublayers {
		if sl.ID == guardSublayer {
			haveSublayer = true
		}
	}
	if !haveSublayer {
		err := sess.AddSublayer(&wf.Sublayer{
			ID:          guardSublayer,
			Name:        "Slipstream VPN guard",
			Description: "Holds the traffic while the Slipstream service is not running",
			Provider:    guardProvider,
			Persistent:  true,
			Weight:      guardSublayerWeight,
		})
		if err != nil && !alreadyThere(err) {
			_ = g.Close()
			return nil, false, fmt.Errorf("add the guard sublayer: %w", err)
		}
	}
	adopted = haveProvider || haveSublayer

	rules, err := guardRuleSet(opts.IPv6, appID)
	if err != nil {
		if !adopted {
			_ = releaseGuardFrom(sess, theGuard())
		}
		_ = g.Close()
		return nil, false, err
	}

	// Inspect existing rules before adding so that if an adopted rule differs
	// (e.g. the service binary moved, changing its ALE AppID), we replace it
	// cleanly instead of keeping a stale permit that blocks the service itself.
	existingByID := map[wf.RuleID]*wf.Rule{}
	if adopted {
		if listed, listErr := sess.Rules(); listErr == nil {
			for _, r := range listed {
				if theGuard().owns(r) {
					existingByID[r.ID] = r
				}
			}
		}
	}

	wanted := map[wf.RuleID]bool{}
	for _, wr := range rules {
		wanted[wr.ID] = true
		if prev, ok := existingByID[wr.ID]; ok {
			if guardRulesMatch(prev, wr) {
				continue
			}
			_ = sess.DeleteRule(wr.ID)
		}
		if err := sess.AddRule(wr); err != nil && !alreadyThere(err) {
			if !adopted {
				_ = releaseGuardFrom(sess, theGuard())
			}
			_ = g.Close()
			return nil, false, fmt.Errorf("add the guard rule %q: %w", wr.Name, err)
		}
	}
	// Rules the guard no longer has go, but only after the new ones are in: the
	// ids of the other layout by name, an older version's by listing.
	for _, id := range theGuard().rules {
		if !wanted[id] {
			_ = sess.DeleteRule(id)
		}
	}
	listed, _ := sess.Rules()
	for _, r := range listed {
		if theGuard().owns(r) && !wanted[r.ID] {
			_ = sess.DeleteRule(r.ID)
		}
	}
	return g, adopted, nil
}

func guardRulesMatch(a, b *wf.Rule) bool {
	if a.Layer != b.Layer || a.Sublayer != b.Sublayer || a.Action != b.Action || a.HardAction != b.HardAction {
		return false
	}
	return reflect.DeepEqual(a.Conditions, b.Conditions)
}

// guardInSystem says whether the rules of the persistent guard are there. A
// firewall that cannot be read (no administrator rights, where no guard could
// have been installed by us either) counts as none.
func guardInSystem() bool {
	sess, err := wf.New(&wf.Options{
		Name:        "Slipstream VPN guard",
		Description: "Looks for the guard of the Slipstream service",
		Dynamic:     true,
	})
	if err != nil {
		return false
	}
	defer sess.Close()
	set := theGuard()
	listed, err := sess.Rules()
	if err == nil {
		for _, r := range listed {
			if set.owns(r) {
				return true
			}
		}
		return false
	}
	// The filters cannot be listed: the sublayer, which a release removes, says
	// whether there was one.
	sublayers, err := sess.Sublayers()
	if err != nil {
		return false
	}
	for _, sl := range sublayers {
		if sl.ID == set.sublayer {
			return true
		}
	}
	return false
}

// releaseGuard takes the persistent guard down: every rule of the provider, the
// sublayer and the provider itself. It is what an explicit Stop does, and what
// the `release` command does when the service cannot start. Safe when there is
// no guard.
func releaseGuard() error {
	sess, err := wf.New(&wf.Options{
		Name:        "Slipstream VPN guard",
		Description: "Removes the guard of the Slipstream service",
		Dynamic:     false,
	})
	if err != nil {
		return fmt.Errorf("open the Windows Filtering Platform to release the guard (needs administrator rights): %w", err)
	}
	defer sess.Close()
	return releaseGuardFrom(sess, theGuard())
}

// releaseGuardFrom deletes everything by its key, so that nothing has to be
// found first. Listing the filters only adds the rules no id is known for. The
// error names every object that stayed.
func releaseGuardFrom(fw guardFirewall, set guardObjects) error {
	var failed []error
	remove := func(err error, what string, args ...any) {
		if err != nil && !notThere(err) {
			failed = append(failed, fmt.Errorf("delete "+what+": %w", append(args, err)...))
		}
	}

	for _, id := range set.rules {
		remove(fw.DeleteRule(id), "the guard rule %v", windows.GUID(id))
	}
	listed, listErr := fw.Rules()
	for _, r := range listed {
		if set.owns(r) {
			remove(fw.DeleteRule(r.ID), "the guard rule %q (%v)", r.Name, windows.GUID(r.ID))
		}
	}
	remove(fw.DeleteSublayer(set.sublayer), "the guard sublayer")
	remove(fw.DeleteProvider(set.provider), "the guard provider")

	if len(failed) > 0 && listErr != nil {
		failed = append(failed, fmt.Errorf("the filters could not be listed: %w", listErr))
	}
	return errors.Join(failed...)
}

// ReleaseKillSwitch is the emergency way out: it removes the persistent guard
// and forgets the kept session of the service, for a PC whose service cannot
// start and whose traffic stays blocked. It needs administrator rights.
func ReleaseKillSwitch(paths Paths) error {
	if err := releaseGuard(); err != nil {
		return err
	}
	return newSessionStore(paths).Clear()
}
