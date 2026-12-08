package core

import (
	"encoding/json"
	"testing"
)

// forceProxyConfig builds a provider-like config whose routing sends one
// domain direct, one to the blackhole and one to the DNS outbound. optIn is
// the top-level key (or nothing) that asks for ForceProxy.
func forceProxyConfig(optIn string) string {
	return `{` + optIn + `
		"outbounds": [
			{"protocol": "vless", "tag": "proxy",
			 "settings": {"vnext": [{"address": "10.0.0.1", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]}]},
			 "streamSettings": {"network": "tcp", "security": "none"}},
			{"protocol": "freedom", "tag": "direct"},
			{"protocol": "blackhole", "tag": "block"},
			{"protocol": "dns", "tag": "dns-out"}
		],
		"routing": {"rules": [
			{"type": "field", "domain": ["full:example.com"], "outboundTag": "direct"},
			{"type": "field", "domain": ["full:ads.example"], "outboundTag": "block"},
			{"type": "field", "inboundTag": ["socks"], "port": 53, "outboundTag": "dns-out"},
			{"type": "field", "domain": ["full:proxy.example"], "outboundTag": "proxy"}
		]}
	}`
}

// hardenDecoded runs hardenConfig and decodes the result.
func hardenDecoded(t *testing.T, configJson string) map[string]any {
	t.Helper()
	out, err := hardenConfig(configJson, proxyParams{}, false)
	if err != nil {
		t.Fatalf("hardenConfig: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatalf("decode the hardened config: %v", err)
	}
	return cfg
}

// decodedRules returns the routing rules of a decoded config.
func decodedRules(t *testing.T, cfg map[string]any) []map[string]any {
	t.Helper()
	routing, ok := cfg["routing"].(map[string]any)
	if !ok {
		t.Fatalf("routing = %v, want an object", cfg["routing"])
	}
	rules, ok := routing["rules"].([]any)
	if !ok {
		t.Fatalf("routing.rules = %v, want a list", routing["rules"])
	}
	out := make([]map[string]any, 0, len(rules))
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("rule = %v, want an object", raw)
		}
		out = append(out, rule)
	}
	return out
}

// ruleTag is the outboundTag of a decoded rule, "" when there is none.
func ruleTag(rule map[string]any) string {
	tag, _ := rule["outboundTag"].(string)
	return tag
}

// outboundTags lists the tags of the outbounds of a decoded config, in order.
func outboundTags(t *testing.T, cfg map[string]any) []string {
	t.Helper()
	outbounds, ok := cfg["outbounds"].([]any)
	if !ok {
		t.Fatalf("outbounds = %v, want a list", cfg["outbounds"])
	}
	tags := make([]string, 0, len(outbounds))
	for _, raw := range outbounds {
		o, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("outbound = %v, want an object", raw)
		}
		tag, _ := o["tag"].(string)
		tags = append(tags, tag)
	}
	return tags
}

// A config that opts in has every rule that sends traffic to a direct outbound
// sent through the proxy instead. Rules to the blackhole and to the DNS
// outbound stay as they are: they do not leak anything.
func TestForceProxySendsDirectRulesThroughTheProxy(t *testing.T) {
	cfg := hardenDecoded(t, forceProxyConfig(`"forceProxy": true,`))

	if _, ok := cfg["forceProxy"]; ok {
		t.Error("the opt-in key reached xray: nothing but the sanitizer may read it")
	}

	rules := decodedRules(t, cfg)
	want := []string{"proxy", "block", "dns-out", "proxy"}
	for i, w := range want {
		if got := ruleTag(rules[i]); got != w {
			t.Errorf("rule %d outboundTag = %q, want %q", i, got, w)
		}
	}

	if tags := outboundTags(t, cfg); len(tags) != 4 || tags[0] != "proxy" {
		t.Errorf("outbound tags = %v, want the proxy first and the rest kept", tags)
	}
}

// Without the opt-in nothing changes: a provider is still allowed to route
// some or all traffic direct, which is what a bypass does on purpose.
func TestForceProxyIsOptIn(t *testing.T) {
	for _, optIn := range []string{"", `"forceProxy": false,`} {
		t.Run(optIn, func(t *testing.T) {
			cfg := hardenDecoded(t, forceProxyConfig(optIn))
			if got := ruleTag(decodedRules(t, cfg)[0]); got != "direct" {
				t.Errorf("outboundTag = %q, want direct: the sanitizer changed a config that did not opt in", got)
			}
		})
	}
}

// The opt-in key is read like every other provider key, ignoring case.
func TestForceProxyOptInIgnoresCase(t *testing.T) {
	for _, key := range []string{"forceProxy", "ForceProxy", "FORCEPROXY"} {
		t.Run(key, func(t *testing.T) {
			cfg := hardenDecoded(t, forceProxyConfig(`"`+key+`": true,`))
			if got := ruleTag(decodedRules(t, cfg)[0]); got != "proxy" {
				t.Errorf("outboundTag = %q, want proxy", got)
			}
		})
	}
}

// A config whose first outbound is direct would send everything no rule
// matched out with the real address. With the opt-in, the proxy becomes the
// first outbound, and the rules that named the direct one name the proxy.
func TestForceProxyMovesTheProxyFirst(t *testing.T) {
	const cfg = `{
		"forceProxy": true,
		"outbounds": [
			{"protocol": "freedom", "tag": "direct"},
			{"protocol": "vless", "tag": "real",
			 "settings": {"vnext": [{"address": "10.0.0.1", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]}]},
			 "streamSettings": {"network": "tcp", "security": "none"}}
		],
		"routing": {"rules": [{"type": "field", "domain": ["full:x.example"], "outboundTag": "direct"}]}
	}`
	got := hardenDecoded(t, cfg)

	if tags := outboundTags(t, got); len(tags) != 2 || tags[0] != "real" || tags[1] != "direct" {
		t.Errorf("outbound tags = %v, want the real proxy first", tags)
	}
	if tag := ruleTag(decodedRules(t, got)[0]); tag != "real" {
		t.Errorf("outboundTag = %q, want real (the proxy outbound)", tag)
	}
}

// A balancer can select the direct outbound by prefix and send traffic there
// without any rule naming it. With the opt-in, rules that use such a balancer
// go to the proxy; rules that use a balancer over the proxy only stay as they
// are.
func TestForceProxyNeutralizesBalancersThatReachDirect(t *testing.T) {
	const cfg = `{
		"forceProxy": true,
		"outbounds": [
			{"protocol": "vless", "tag": "proxy",
			 "settings": {"vnext": [{"address": "10.0.0.1", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]}]},
			 "streamSettings": {"network": "tcp", "security": "none"}},
			{"protocol": "freedom", "tag": "direct"}
		],
		"routing": {
			"rules": [
				{"type": "field", "domain": ["full:a.example"], "balancerTag": "leaky"},
				{"type": "field", "domain": ["full:b.example"], "balancerTag": "everything"},
				{"type": "field", "domain": ["full:c.example"], "balancerTag": "fallback"},
				{"type": "field", "domain": ["full:d.example"], "balancerTag": "clean"},
				{"type": "field", "domain": ["full:e.example"], "balancerTag": "csv"}
			],
			"balancers": [
				{"tag": "leaky", "selector": ["dir"]},
				{"tag": "everything", "selector": [""]},
				{"tag": "fallback", "selector": ["proxy"], "fallbackTag": "direct"},
				{"tag": "clean", "selector": ["proxy"]},
				{"tag": "csv", "selector": "dir,proxy"}
			]
		}
	}`
	rules := decodedRules(t, hardenDecoded(t, cfg))

	for i, name := range map[int]string{0: "leaky", 1: "everything", 2: "fallback", 4: "csv"} {
		if got := ruleTag(rules[i]); got != "proxy" {
			t.Errorf("rule for the %q balancer = %q, want the proxy", name, got)
		}
		if _, ok := rules[i]["balancerTag"]; ok {
			t.Errorf("rule for the %q balancer still has a balancerTag", name)
		}
	}
	if got, _ := rules[3]["balancerTag"].(string); got != "clean" {
		t.Errorf("rule for the clean balancer = %q, want the balancer kept", got)
	}
}

// ForceProxy cannot be honoured without a proxy outbound: refusing is safer
// than starting a tunnel that sends everything out with the real address.
func TestForceProxyRefusesAConfigWithNothingToProxyThrough(t *testing.T) {
	for _, cfg := range []string{
		`{"forceProxy": true, "outbounds": [{"protocol": "freedom", "tag": "direct"}]}`,
		`{"forceProxy": true, "outbounds": []}`,
		`{"forceProxy": true}`,
	} {
		if _, err := hardenConfig(cfg, proxyParams{}, false); err == nil {
			t.Errorf("hardenConfig(%s) accepted a config with nothing to proxy through", cfg)
		}
	}
}

// A malformed opt-in must fail loudly: reading it as off would quietly leave
// the leak the user asked to close.
func TestForceProxyRefusesANonBooleanOptIn(t *testing.T) {
	for _, optIn := range []string{
		`"forceProxy": "true",`,
		`"forceProxy": null,`,
		`"ForceProxy": null, "forceProxy": true,`,
	} {
		t.Run(optIn, func(t *testing.T) {
			if _, err := hardenConfig(forceProxyConfig(optIn), proxyParams{}, false); err == nil {
				t.Fatalf("hardenConfig accepted %s", optIn)
			}
		})
	}
}

// A provider config that already contains "ForceProxy": false must not disable
// the app's "forceProxy": true via case-folded key deduplication: any true
// spelling wins (fail-closed) and all spellings are removed.
func TestForceProxyCaseFoldCollisionFailsClosed(t *testing.T) {
	for _, optIn := range []string{
		`"ForceProxy": false, "forceProxy": true,`,
		`"FORCEPROXY": false, "forceProxy": true,`,
		`"forceProxy": true, "ForceProxy": false,`,
		`"forceProxy": false, "ForceProxy": true,`,
	} {
		t.Run(optIn, func(t *testing.T) {
			cfg := hardenDecoded(t, forceProxyConfig(optIn))
			for k := range cfg {
				if k == "forceProxy" || k == "ForceProxy" || k == "FORCEPROXY" {
					t.Errorf("opt-in key %q survived hardenConfig", k)
				}
			}
			if got := ruleTag(decodedRules(t, cfg)[0]); got != "proxy" {
				t.Errorf("rule 0 outboundTag = %q, want proxy (fail-closed)", got)
			}
		})
	}
}

// Under forceProxy, DNS must not bypass the proxy through +local/localhost
// servers or a dns outbound configured with rewriteServer / direct action.
func TestForceProxyHardensDNSServersAndDNSOutbound(t *testing.T) {
	const cfg = `{
		"forceProxy": true,
		"dns": {
			"servers": [
				"localhost",
				"https+local://1.1.1.1/dns-query",
				{"address": "tcp+local://8.8.8.8", "port": 53},
				{"address": "h2c+local://9.9.9.9/dns-query"},
				{"address": "quic+local://dns.adguard.com"},
				{"address": "localhost", "domains": ["geosite:cn"]},
				"1.1.1.1"
			]
		},
		"outbounds": [
			{"protocol": "vless", "tag": "proxy",
			 "settings": {"vnext": [{"address": "10.0.0.1", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]}]},
			 "streamSettings": {"network": "tcp", "security": "none"}},
			{"protocol": "dns", "tag": "dns-out",
			 "settings": {"address": "8.8.8.8", "port": 53, "network": "udp", "nonIPQuery": "skip"}},
			{"protocol": "dns", "tag": "dns-rules",
			 "settings": {"rewriteAddress": "9.9.9.9", "rewritePort": 53, "rewriteNetwork": "tcp",
			              "rules": [{"action": "direct", "qType": "16"}]}}
		],
		"routing": {"rules": [{"type": "field", "port": 53, "outboundTag": "dns-out"}]}
	}`

	hardened, err := hardenConfig(cfg, proxyParams{}, false)
	if err != nil {
		t.Fatalf("hardenConfig: %v", err)
	}
	if _, err := buildCoreConfig(hardened, ""); err != nil {
		t.Fatalf("buildCoreConfig(hardened): %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal([]byte(hardened), &decoded); err != nil {
		t.Fatalf("decode hardened: %v", err)
	}

	dnsBlock, _ := decoded["dns"].(map[string]any)
	servers, _ := dnsBlock["servers"].([]any)
	if len(servers) != 4 {
		t.Fatalf("dns.servers = %v (len %d), want 4 (localhost and quic+local dropped, +local rewritten)", servers, len(servers))
	}
	if servers[0] != "https://1.1.1.1/dns-query" {
		t.Errorf("servers[0] = %v, want https://1.1.1.1/dns-query", servers[0])
	}
	if s1, _ := servers[1].(map[string]any); s1["address"] != "tcp://8.8.8.8" {
		t.Errorf("servers[1] = %v, want tcp://8.8.8.8", servers[1])
	}
	if s2, _ := servers[2].(map[string]any); s2["address"] != "h2c://9.9.9.9/dns-query" {
		t.Errorf("servers[2] = %v, want h2c://9.9.9.9/dns-query", servers[2])
	}
	if servers[3] != "1.1.1.1" {
		t.Errorf("servers[3] = %v, want 1.1.1.1", servers[3])
	}

	// Both dns outbounds must lose rewrite/direct settings and chain through proxy.
	outbounds, _ := decoded["outbounds"].([]any)
	for _, raw := range outbounds {
		o, _ := raw.(map[string]any)
		if o["protocol"] != "dns" {
			continue
		}
		if settings, ok := o["settings"].(map[string]any); ok {
			for _, forbidden := range []string{"address", "port", "network", "rewriteAddress", "rewritePort", "rewriteNetwork", "rules", "nonIPQuery", "blockTypes"} {
				if _, exists := settings[forbidden]; exists {
					t.Errorf("dns outbound %v kept forbidden setting %q", o["tag"], forbidden)
				}
			}
		}
		ss, _ := o["streamSettings"].(map[string]any)
		sockopt, _ := ss["sockopt"].(map[string]any)
		if sockopt["dialerProxy"] != "proxy" {
			t.Errorf("dns outbound %v dialerProxy = %v, want proxy", o["tag"], sockopt["dialerProxy"])
		}
	}

	// A dns block whose only servers are local must be refused rather than
	// letting xray fall back to its built-in localhost DNS client.
	for _, onlyLocal := range []string{
		`{"forceProxy": true, "dns": {"servers": ["localhost"]}, "outbounds": [{"protocol": "socks", "tag": "proxy"}]}`,
		`{"forceProxy": true, "dns": {"servers": ["quic+local://dns.adguard.com"]}, "outbounds": [{"protocol": "socks", "tag": "proxy"}]}`,
		`{"forceProxy": true, "dns": {"servers": []}, "outbounds": [{"protocol": "socks", "tag": "proxy"}]}`,
	} {
		if _, err := hardenConfig(onlyLocal, proxyParams{}, false); err == nil {
			t.Errorf("hardenConfig accepted forceProxy config with no proxied DNS server: %s", onlyLocal)
		}
	}
}

// The rewritten config must still build in xray, with the proxy as the default
// route and the provider's direct rule pointing at it.
func TestForceProxyBuildsAConfigThatUsesTheProxy(t *testing.T) {
	hardened, err := hardenConfig(withBlock(t, "forceProxy", "true"), proxyParams{}, false)
	if err != nil {
		t.Fatalf("hardenConfig: %v", err)
	}
	built, err := buildCoreConfig(hardened, "")
	if err != nil {
		t.Fatalf("buildCoreConfig: %v", err)
	}
	if len(built.Outbound) == 0 || built.Outbound[0].Tag != "proxy" {
		t.Fatalf("the first outbound is not the proxy: %v", built.Outbound)
	}
	rc := builtRouterConfig(t, built)
	if len(rc.Rule) != 1 {
		t.Fatalf("rules = %d, want 1", len(rc.Rule))
	}
	if got := rc.Rule[0].GetTag(); got != "proxy" {
		t.Errorf("the built rule goes to %q, want proxy", got)
	}
}
