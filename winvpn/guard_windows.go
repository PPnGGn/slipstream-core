//go:build windows

package winvpn

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// fwpEmptyEnum is FWP_E_... (0x80320033): "the enumeration template or
// subscription will never match any objects". Windows returns it when the
// filter enumeration is narrowed to a provider that has no filters, which is
// exactly the state of the guard after it was released: the rules are gone and
// only the provider and the sublayer remain.
const fwpEmptyEnum = syscall.Errno(0x80320033)

// rulesByProvider is RulesByProvider with an empty provider read as no rules.
// Without this a released guard makes the next start fail: Windows refuses to
// create the enumeration handle before a single rule is added.
func rulesByProvider(sess *wf.Session, provider wf.ProviderID) ([]*wf.Rule, error) {
	rules, err := sess.RulesByProvider(provider)
	if err != nil && isNoFilter(err) {
		return nil, nil
	}
	return rules, err
}

func isNoFilter(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == fwpEmptyEnum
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
		if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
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
		if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			_ = g.Close()
			return nil, false, fmt.Errorf("add the guard sublayer: %w", err)
		}
	}

	existing, err := rulesByProvider(sess, guardProvider)
	if err != nil {
		_ = g.Close()
		return nil, false, fmt.Errorf("read the guard rules: %w", err)
	}
	adopted = haveProvider || haveSublayer || len(existing) > 0
	have := make(map[wf.RuleID]bool, len(existing))
	for _, r := range existing {
		have[r.ID] = true
	}

	wanted := map[wf.RuleID]bool{}
	for _, r := range planGuard(opts.IPv6) {
		layer := 0
		rules, err := toWFRulesWithID(r, 0, appID, func() (wf.RuleID, error) {
			id := guardRuleID(r.Name, layer)
			layer++
			return id, nil
		})
		if err != nil {
			_ = g.Close()
			return nil, false, err
		}
		for _, wr := range rules {
			wr.Sublayer, wr.Provider, wr.Persistent = guardSublayer, guardProvider, true
			wanted[wr.ID] = true
			if have[wr.ID] {
				continue
			}
			if err := sess.AddRule(wr); err != nil {
				_ = g.Close()
				return nil, false, fmt.Errorf("add the guard rule %q: %w", wr.Name, err)
			}
		}
	}
	// Rules of an older layout go, but only after the new ones are in.
	for id := range have {
		if !wanted[id] {
			_ = sess.DeleteRule(id)
		}
	}
	return g, adopted, nil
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
	rules, err := rulesByProvider(sess, guardProvider)
	return err == nil && len(rules) > 0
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

	var firstErr error
	keep := func(err error) {
		if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) && firstErr == nil {
			firstErr = err
		}
	}

	rules, err := rulesByProvider(sess, guardProvider)
	if err != nil {
		return fmt.Errorf("read the guard rules: %w", err)
	}
	for _, r := range rules {
		keep(sess.DeleteRule(r.ID))
	}

	sublayers, err := sess.Sublayers(guardProvider)
	if err != nil {
		keep(err)
	} else {
		for _, sl := range sublayers {
			if sl.ID == guardSublayer {
				keep(sess.DeleteSublayer(sl.ID))
			}
		}
	}

	providers, err := sess.Providers()
	if err != nil {
		keep(err)
	} else {
		for _, p := range providers {
			if p.ID == guardProvider {
				keep(sess.DeleteProvider(p.ID))
			}
		}
	}
	return firstErr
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
