//go:build windows

package winvpn

import (
	"fmt"
	"syscall"
	"testing"

	"github.com/tailscale/wf"
)

// A released guard leaves its provider without a single filter, and Windows
// refuses to enumerate that: the error means "no rules", not "broken".
func TestIsNoFilterReadsTheEmptyProviderAsNoRules(t *testing.T) {
	if !isNoFilter(syscall.Errno(0x80320033)) {
		t.Fatal("the empty enumeration error is not recognized")
	}
	if !isNoFilter(fmt.Errorf("read the guard rules: %w", syscall.Errno(0x80320033))) {
		t.Fatal("a wrapped empty enumeration error is not recognized")
	}
	if isNoFilter(syscall.Errno(5)) {
		t.Fatal("an access error is taken for an empty provider")
	}
	if isNoFilter(nil) {
		t.Fatal("nil is taken for an error")
	}
}

// The guard meets its own rules after a crash by their ids: it must not add a
// second set beside them. So the ids are fixed from one run to the next, and no
// two rules (or two layers of one rule) share one.
func TestGuardRuleIDIsStableAndDistinct(t *testing.T) {
	byLabel := map[string]wf.RuleID{}
	for _, ipv6 := range []bool{false, true} {
		seen := map[wf.RuleID]string{}
		for _, r := range planGuard(ipv6) {
			for layer := 0; layer < 2; layer++ {
				id := guardRuleID(r.Name, layer)
				if again := guardRuleID(r.Name, layer); again != id {
					t.Errorf("%q layer %d: the id changes between calls", r.Name, layer)
				}
				label := fmt.Sprintf("%q layer %d", r.Name, layer)
				if other, ok := seen[id]; ok {
					t.Errorf("ipv6=%t: %s and %s share the id %v", ipv6, label, other, id)
				}
				seen[id] = label
				if prev, ok := byLabel[label]; ok && prev != id {
					t.Errorf("%s changed id across plans: %v vs %v", label, prev, id)
				}
				byLabel[label] = id
			}
		}
	}
}

// A rule that is added between versions gets an id of its own, so the guard
// does not silently take the rule of another name for it.
func TestGuardRuleIDDependsOnTheName(t *testing.T) {
	if guardRuleID("guard: block ICMP", 0) == guardRuleID("guard: block everything else", 0) {
		t.Error("two different rules got the same id")
	}
}
