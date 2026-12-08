//go:build windows

package winvpn

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core/device"
	t2stun "github.com/xjasonlyu/tun2socks/v2/core/device/tun"
	"golang.org/x/sys/windows"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	slipcore "slipstream-core/core"
)

const (
	adapterName = "Slipstream"
	// adapterType is the "tunnel type" Wintun files its adapters under.
	adapterType = "Slipstream"
)

// adapterGUID is the identity of our adapter, the same for every session and
// every run. Without it Windows meets a new adapter each time, makes a new
// network profile for it ("Network 2", "Network 3", ...) and fills the registry
// and the list of networks with them. With it the adapter keeps its profile.
var adapterGUID = windows.GUID{
	Data1: 0x3b2e7c14, Data2: 0x5a6f, Data3: 0x4d3c,
	Data4: [8]byte{0x9e, 0x18, 0x6a, 0x4f, 0x2c, 0x7b, 0x8d, 0x90},
}

// tunBackend is the TUN mode: a Wintun adapter that the whole PC sends its
// traffic into, the core on the other end of it, and what keeps the core's own
// traffic out of it (egress). It is the Tun of the controller.
type tunBackend struct {
	mu sync.Mutex
	eg *egress   // non-nil while the tunnel is up
	fw *firewall // the rules of the tunnel, likewise
	g  *guard    // the persistent guard, while the kill switch is on
}

// Start brings the tunnel up, in the order that matters:
//
//  1. egress: the core's sockets are tied to the physical adapter and its
//     resolver is in place. Before anything else, because from the moment the
//     routes exist, a socket that is not tied runs into the tunnel;
//  2. the adapter, with its address, DNS and metric;
//  3. the core (xray, and the network stack on the adapter);
//  4. the firewall rules (DNS guard, IPv6 block, LAN, kill switch);
//  5. the persistent guard, if the kill switch is on: from here a crash of the
//     service leaves the traffic blocked instead of letting it out;
//  6. the routes: last, so that no traffic is sent into the adapter before
//     something reads it, and none before the rules are there.
//
// A failure at any step takes the earlier ones back, except the guard: a guard
// that was installed stays until Stop, so the PC is never let out while the
// start is failing and the guard could have held it.
func (b *tunBackend) Start(configJson, assetDir string, opts TunOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.startLocked(configJson, assetDir, opts)
}

func (b *tunBackend) startLocked(configJson, assetDir string, opts TunOptions) error {
	if b.eg != nil {
		return errors.New("the tunnel is already up")
	}

	network, err := slipcore.NewTunnelNetwork()
	if err != nil {
		return err
	}
	plan, err := planTunnel(network, opts)
	if err != nil {
		return err
	}

	var (
		succeeded       bool
		eg              *egress
		fw              *firewall
		coreStarted     bool
		freshGuardAdded bool
	)
	defer func() {
		if succeeded {
			return
		}
		if freshGuardAdded {
			_ = releaseGuard()
			_ = b.g.Close()
			b.g = nil
		}
		if fw != nil {
			_ = fw.Close()
		}
		if coreStarted {
			_ = slipcore.Stop()
		}
		if eg != nil {
			eg.Close()
		}
	}()

	eg, err = startEgress(netip.MustParseAddr(network.DNS4))
	if err != nil {
		return err
	}

	dev, luid, err := openAdapter(plan)
	if err != nil {
		return err
	}
	eg.setOurLUID(uint64(luid))

	// From here the device is the core's: it closes it when the start fails.
	if err := slipcore.StartDevice(configJson, dev, assetDir); err != nil {
		return err
	}
	coreStarted = true
	// The firewall before the routes: the moment traffic starts to flow into the
	// tunnel, the DNS guard and the rest are already there. A tunnel without them
	// is not what the user asked for, so a failure here fails the start.
	fw, err = enableFirewall(uint64(luid), FirewallOptions{KillSwitch: opts.KillSwitch, IPv6: opts.IPv6, LanBypass: opts.LanBypass})
	if err != nil {
		return fmt.Errorf("the firewall rules of the tunnel: %w", err)
	}
	hadGuard := b.g != nil
	if opts.KillSwitch {
		// The guard is placed before the routes, so that a crash at any moment
		// from here on leaves the traffic blocked. A guard that is already there
		// (the service died under a protected session) is adopted, not doubled.
		g, adopted, err := installGuard(opts)
		if err != nil {
			return fmt.Errorf("the persistent guard of the kill switch: %w", err)
		}
		freshGuardAdded = !hadGuard && !adopted
		_ = b.g.Close()
		b.g = g
	} else {
		// A guard an earlier crash left would keep the PC cut off although this
		// session does not ask for one. Release it only after our dynamic DNS/IPv6
		// guards are in place, so the gap while the core starts never leaks.
		if err := releaseGuard(); err != nil {
			return fmt.Errorf("release the guard of an earlier session: %w", err)
		}
		_ = b.g.Close()
		b.g = nil
	}
	if err := addRoutes(luid, plan); err != nil {
		return err
	}
	b.eg, b.fw = eg, fw
	succeeded = true

	slipcore.LogInfo(fmt.Sprintf("tunnel is up: adapter %s, %s, DNS %v, kill switch %t, IPv6 %t, LAN bypass %t",
		adapterName, plan.Addr4, plan.DNS4, opts.KillSwitch, opts.IPv6, opts.LanBypass), "service")
	return nil
}

// Restart brings the tunnel up again after it was lost, keeping the firewall
// and the egress of the held session: the traffic stays blocked while there is
// no tunnel. The core is stopped first, the adapter is made anew, the core
// starts on it, the tunnel permit moves to the new adapter and the routes come
// last. A failure at any step leaves the firewall up, so the traffic stays
// blocked rather than going out with the real address.
func (b *tunBackend) Restart(configJson, assetDir string, opts TunOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.eg == nil || b.fw == nil {
		// The first attempt after a crash: the guard of the dead session is in
		// the system, but there is no tunnel of ours to rebuild under it.
		return b.startLocked(configJson, assetDir, opts)
	}

	network, err := slipcore.NewTunnelNetwork()
	if err != nil {
		return err
	}
	plan, err := planTunnel(network, opts)
	if err != nil {
		return err
	}

	// The new request may want other rules: bring the guard into step before
	// anything is taken down, so a reconnect that keeps the kill switch on is not
	// protected by an older set for a moment.
	if opts.KillSwitch {
		g, _, err := installGuard(opts)
		if err != nil {
			return err
		}
		_ = b.g.Close()
		b.g = g
	}

	// The core only: the firewall stays, so the traffic is held while nothing
	// reads the adapter.
	if err := slipcore.Stop(); err != nil {
		slipcore.LogError("restart: stopping the core of the lost tunnel: "+err.Error(), "service")
	}
	dev, luid, err := openAdapter(plan)
	if err != nil {
		return err
	}
	b.eg.setOurLUID(uint64(luid))
	if err := slipcore.StartDevice(configJson, dev, assetDir); err != nil {
		return err
	}
	newOpts := FirewallOptions{KillSwitch: opts.KillSwitch, IPv6: opts.IPv6, LanBypass: opts.LanBypass}
	if b.fw.opts != newOpts {
		// The rules of the held session were made for other choices. The guard,
		// installed above, holds the traffic while they change places. Clear
		// b.fw right after closing so a subsequent enableFirewall failure never
		// leaves a closed *firewall looking active to Holding() or the next Restart.
		err := b.fw.Close()
		b.fw = nil
		if err != nil {
			_ = slipcore.Stop()
			return fmt.Errorf("take the rules of the held session down: %w", err)
		}
		fw, err := enableFirewall(uint64(luid), newOpts)
		if err != nil {
			_ = slipcore.Stop()
			return err
		}
		b.fw = fw
	} else if err := b.fw.setTunnelLUID(uint64(luid)); err != nil {
		_ = slipcore.Stop()
		return err
	}
	if !opts.KillSwitch {
		// The user turned the kill switch off: the new rules are in place, and
		// the guard of the held session (or one an earlier crash left) goes.
		if err := releaseGuard(); err != nil {
			_ = slipcore.Stop()
			return fmt.Errorf("release the guard of the held session: %w", err)
		}
		_ = b.g.Close()
		b.g = nil
	}
	if err := addRoutes(luid, plan); err != nil {
		_ = slipcore.Stop()
		return err
	}

	slipcore.LogInfo(fmt.Sprintf("tunnel is back: adapter %s, %s, DNS %v", adapterName, plan.Addr4, plan.DNS4), "service")
	return nil
}

// Holding says whether blocking rules are in the system: ours with the kill
// switch on, or the persistent guard, which may be a dead service's that this
// one has not adopted.
func (b *tunBackend) Holding() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.g != nil || (b.fw != nil && b.fw.opts.KillSwitch) {
		return true
	}
	return guardInSystem()
}

// Stop takes the tunnel down. Stopping the core closes the adapter, and an
// adapter that is gone takes its address, its DNS and its routes with it: there
// is nothing to undo one by one. The dynamic rules of the session go, then the
// persistent guard, then the egress: the traffic stays blocked until the tunnel
// is really gone, and only an explicit Stop lets the PC out with its own address
// again. Safe to call when nothing runs; the guard is released even when only a
// dead session's guard is in the system (see RestoreSession).
func (b *tunBackend) Stop() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	err := slipcore.Stop()
	if b.fw != nil {
		if ferr := b.fw.Close(); err == nil {
			err = ferr
		}
		b.fw = nil
	}
	if gerr := releaseGuard(); gerr == nil {
		_ = b.g.Close()
		b.g = nil
	} else if b.g != nil || !errors.Is(gerr, windows.ERROR_ACCESS_DENIED) || guardInSystem() {
		if err == nil {
			err = gerr
		}
	}
	if b.eg != nil {
		b.eg.Close()
		b.eg = nil
	}
	return err
}

// openAdapter makes the Wintun adapter and gives it its address, DNS and
// metric. The adapter may be left over from a run that was killed (Wintun keeps
// an adapter of the same name), with the address and routes of that session, so
// what is set is set as the whole truth: the old routes are flushed, the
// addresses replaced.
func openAdapter(plan tunPlan) (dev device.Device, luid winipcfg.LUID, err error) {
	wgtun.WintunTunnelType = adapterType
	wgtun.WintunStaticRequestedGUID = &adapterGUID

	d, err := t2stun.Open(adapterName, uint32(plan.MTU))
	if err != nil {
		return nil, 0, fmt.Errorf("create the Wintun adapter (wintun.dll must be next to the program, and the service must run as administrator or SYSTEM): %w", err)
	}
	luid, err = winipcfg.LUIDFromGUID(&adapterGUID)
	if err != nil {
		d.Close()
		return nil, 0, fmt.Errorf("find the adapter just made: %w", err)
	}
	if err := configureAdapter(luid, plan); err != nil {
		d.Close()
		return nil, 0, err
	}
	return d, luid, nil
}

// retryNotFound runs f again while the adapter is not there yet for the
// network stack: a moment after Wintun makes it, the calls that configure it
// answer "not found".
func retryNotFound(f func() error) error {
	var err error
	for range 15 {
		if err = f(); !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
	return err
}

// configureAdapter sets the address, DNS, metric and MTU of the adapter.
//
// The metric is 0, the best there is, and fixed: Windows asks the DNS servers of
// the adapters in the order of their metrics, and the tunnel's DNS must be asked
// first. DadTransmits 0 means the address is usable at once, not after a test
// for duplicates that would hold the first packets back.
func configureAdapter(luid winipcfg.LUID, plan tunPlan) error {
	return retryNotFound(func() error {
		if err := configureFamily(luid, windows.AF_INET, plan.Addr4, plan.DNS4, plan.MTU); err != nil {
			return err
		}
		if plan.Addr6.IsValid() {
			return configureFamily(luid, windows.AF_INET6, plan.Addr6, plan.DNS6, plan.MTU)
		}
		// No IPv6 on the adapter: whatever a previous session left there goes.
		_ = luid.FlushIPAddresses(windows.AF_INET6)
		_ = luid.FlushDNS(windows.AF_INET6)
		_ = luid.FlushRoutes(windows.AF_INET6)
		return nil
	})
}

func configureFamily(luid winipcfg.LUID, family winipcfg.AddressFamily, addr netip.Prefix, dns []netip.Addr, mtu int) error {
	if err := luid.FlushRoutes(family); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return fmt.Errorf("clear the routes of the adapter: %w", err)
	}
	if err := luid.SetIPAddressesForFamily(family, []netip.Prefix{addr}); err != nil {
		return fmt.Errorf("set the address %s: %w", addr, err)
	}

	ipif, err := luid.IPInterface(family)
	if err != nil {
		return err
	}
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.ManagedAddressConfigurationSupported = false
	ipif.OtherStatefulConfigurationSupported = false
	ipif.NLMTU = uint32(mtu)
	ipif.UseAutomaticMetric = false
	ipif.Metric = 0
	if err := ipif.Set(); err != nil {
		return fmt.Errorf("set the metric and MTU: %w", err)
	}

	if err := luid.SetDNS(family, dns, nil); err != nil {
		return fmt.Errorf("set the DNS servers: %w", err)
	}
	return nil
}

// addRoutes sends the traffic of the PC into the adapter: the halves of the
// address space of the plan, each with no next hop (the adapter is the next
// hop) and the best metric.
func addRoutes(luid winipcfg.LUID, plan tunPlan) error {
	var v4, v6 []*winipcfg.RouteData
	for _, p := range plan.Routes {
		if p.Addr().Is4() {
			v4 = append(v4, &winipcfg.RouteData{Destination: p, NextHop: netip.IPv4Unspecified(), Metric: 0})
		} else {
			v6 = append(v6, &winipcfg.RouteData{Destination: p, NextHop: netip.IPv6Unspecified(), Metric: 0})
		}
	}
	return retryNotFound(func() error {
		if err := luid.SetRoutesForFamily(windows.AF_INET, v4); err != nil {
			return fmt.Errorf("add the IPv4 routes: %w", err)
		}
		if len(v6) > 0 {
			if err := luid.SetRoutesForFamily(windows.AF_INET6, v6); err != nil {
				return fmt.Errorf("add the IPv6 routes: %w", err)
			}
		}
		return nil
	})
}
