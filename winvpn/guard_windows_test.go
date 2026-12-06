//go:build windows

package winvpn

import (
	"fmt"
	"testing"

	"github.com/tailscale/wf"
)

// The guard meets its own rules after a crash by their ids: it must not add a
// second set beside them. So the ids are fixed from one run to the next, and no
// two rules (or two layers of one rule) share one.
func TestGuardRuleIDIsStableAndDistinct(t *testing.T) {
	seen := map[wf.RuleID]string{}
	for _, ipv6 := range []bool{false, true} {
		for _, r := range planGuard(ipv6) {
			for layer := 0; layer < 2; layer++ {
				id := guardRuleID(r.Name, layer)
				if again := guardRuleID(r.Name, layer); again != id {
					t.Errorf("%q layer %d: the id changes between calls", r.Name, layer)
				}
				label := fmt.Sprintf("%q layer %d", r.Name, layer)
				if other, ok := seen[id]; ok {
					t.Errorf("%s and %s share the id %v", label, other, id)
				}
				seen[id] = label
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
