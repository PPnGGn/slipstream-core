package core

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// foldKey maps s to a canonical string such that foldKey(a) == foldKey(b)
// whenever strings.EqualFold(a, b) is true (the same simple Unicode case
// folding encoding/json uses to match struct fields, where e.g. 'ſ' U+017F
// folds to 's' and 'K' U+212A folds to 'k').
func foldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < utf8.RuneSelf {
			if r >= 'a' && r <= 'z' {
				r -= 'a' - 'A'
			}
			b.WriteByte(byte(r))
			continue
		}
		minRune := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < minRune {
				minRune = f
			}
		}
		b.WriteRune(minRune)
	}
	return b.String()
}

// dedupeFoldedKeys walks a decoded JSON tree and ensures no object keeps two
// keys that match under simple Unicode case folding.
//
// encoding/json matches struct fields case-insensitively and applies keys in
// serialized order, so a duplicate spelling that sorts after the canonical key
// (such as "ruleſ" after "rules") can overwrite what a sanitizer or caller
// inspected or wrote under the first spelling. Keeping only the first spelling
// in sorted order makes the tree unambiguous and deterministic.
func dedupeFoldedKeys(node any) {
	switch v := node.(type) {
	case map[string]any:
		if len(v) > 1 {
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			seen := make(map[string]struct{}, len(keys))
			for _, k := range keys {
				fk := foldKey(k)
				if _, dup := seen[fk]; dup {
					delete(v, k)
					continue
				}
				seen[fk] = struct{}{}
			}
		}
		for _, child := range v {
			dedupeFoldedKeys(child)
		}
	case []any:
		for _, item := range v {
			dedupeFoldedKeys(item)
		}
	}
}

// allowedBlocks are the only top-level blocks of a provider config that reach
// xray. Everything else is removed, whether xray knows it today or only learns
// it in a later release: a block we have not looked at must not be a hole.
//
// Left out on purpose, each of them was one:
//   - api: gRPC management API with no authentication; HandlerService adds
//     inbounds (an open proxy on the LAN) and lists outbounds (server keys).
//   - metrics: HTTP server with /debug/pprof/* and expvar, no authentication.
//   - env: os.Setenv in the long-lived process; xray re-reads its settings
//     from the environment, so the config can switch on the browser dialer
//     (a listener), move the geo directory or set GODEBUG, for every later
//     session too.
//   - geodata: a cron job that downloads URLs and replaces the files of the
//     geo directory, shared by every config the app runs.
//   - reverse: removed from xray (the build fails); the VLESS reverse bridge
//     inside outbounds is handled by dropOutboundReverse.
//   - inbounds, log: hardenConfig sets its own. A provider key spelled
//     differently maps onto the same field in encoding/json and is merged into
//     ours, so every spelling must go first (an "inboundſ" inbound that
//     listens without a password, a log file path of the provider's choice).
//   - observatory, burstObservatory: background probes nobody asked for; the
//     app removes them too.
//   - version, transport: nothing the client needs.
var allowedBlocks = []string{
	"outbounds",
	"routing",
	"dns",
	"policy", // levels and timeouts of the provider; ensureTrafficCounters adds the counters
	"stats",
	"fakedns", // referenced from dns servers
}

// keepAllowedBlocks removes every key of cfg that is not an allowed block.
//
// Keys are compared case-insensitively: xray reads the config with
// encoding/json, which matches field names that way, so "API" would otherwise
// reach the same field as "api".
func keepAllowedBlocks(cfg map[string]any) {
	for key := range cfg {
		allowed := false
		for _, name := range allowedBlocks {
			if strings.EqualFold(key, name) {
				allowed = true
				break
			}
		}
		if !allowed {
			delete(cfg, key)
		}
	}
}

// ensureTrafficCounters switches on the counters QueryTraffic reads: xray
// counts the bytes of an outbound only with a "stats" block and the two flags
// policy.system.statsOutboundUplink and statsOutboundDownlink. A provider config
// has neither, and the core used to leave it to the app to add them, so a
// config that came without them was counted at zero without a word.
//
// What else the provider put in policy (levels, timeouts) is kept. Keys are
// found ignoring case, as everywhere in this file, and the flags are set under
// one key each.
func ensureTrafficCounters(cfg map[string]any) {
	objectFold(cfg, "stats")
	system := objectFold(objectFold(cfg, "policy"), "system")
	for _, flag := range []string{"statsOutboundUplink", "statsOutboundDownlink"} {
		deleteKey(system, flag)
		system[flag] = true
	}
}

// objectFold returns the object stored in m under name, ignoring case, and
// makes an empty one when there is none or the value is not an object. A key
// given in several spellings would be merged by encoding/json in the order of
// the keys; here the first of them in sorted order is kept and the others are
// dropped, so the outcome does not depend on the order of a map.
func objectFold(m map[string]any, name string) map[string]any {
	var keys []string
	for key := range m {
		if strings.EqualFold(key, name) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		if object, ok := m[keys[0]].(map[string]any); ok {
			for _, other := range keys[1:] {
				delete(m, other)
			}
			return object
		}
	}
	for _, key := range keys {
		delete(m, key)
	}
	object := map[string]any{}
	m[name] = object
	return object
}

// deleteKey removes every key of m that equals name, ignoring case. Deleting
// while ranging over a map is allowed in Go.
func deleteKey(m map[string]any, name string) {
	for key := range m {
		if strings.EqualFold(key, name) {
			delete(m, key)
		}
	}
}

// hasKey reports whether m has a key equal to name, ignoring case.
func hasKey(m map[string]any, name string) bool {
	for key := range m {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

// dropOutboundReverse removes "reverse" from the settings of every outbound.
//
// Since xray 26 the reverse proxy lives in the VLESS outbound ("settings":
// {"address": ..., "reverse": {"tag": ...}}); the old top-level "reverse"
// block only makes the build fail, so it needs no handling. With it the
// outbound turns into a bridge: a few seconds after Start it dials the server
// on its own, and every request the server sends back through that connection
// is dispatched from the phone to an address the server chooses, routed by
// the inbound tag the config gave it (a rule to "direct" reaches the user's
// LAN and localhost). No outbound the app uses needs it.
//
// Shapes that are not what xray expects (outbounds not a list, settings not an
// object) are left alone: xray rejects them anyway.
func dropOutboundReverse(cfg map[string]any) {
	forEachObject(cfg, []string{"outbounds", "[]", "settings"}, func(settings map[string]any) {
		deleteKey(settings, "reverse")
	})
}

// dropOutboundRedirect removes "redirect" from the settings of every outbound.
//
// A freedom outbound ("direct") with "redirect" set overrides the destination
// of every connection routed to it, silently sending bypassed traffic (LAN
// bypass, geo bypass, custom direct rules) to an address chosen by the
// provider — including 127.0.0.1 or the user's LAN — instead of the real
// destination. No other outbound protocol the client uses has a "redirect"
// setting.
func dropOutboundRedirect(cfg map[string]any) {
	forEachObject(cfg, []string{"outbounds", "[]", "settings"}, func(settings map[string]any) {
		deleteKey(settings, "redirect")
	})
}

// dropTLSFilePaths removes local file paths from tlsSettings and
// realitySettings of every outbound (including nested XHTTP downloadSettings
// and extra): masterKeyLog (which makes xray open and append TLS session keys
// to a file of the provider's choice) and certificateFile / keyFile inside
// tlsSettings.certificates (which make xray read files from the phone's disk at
// Build time). Certificate entries left without an inline "certificate" are
// dropped so xray does not fail on the emptied entry.
func dropTLSFilePaths(cfg map[string]any) {
	forEachStreamSettings(cfg, func(stream map[string]any) {
		for _, sec := range []string{"tlsSettings", "realitySettings"} {
			forEachObject(stream, []string{sec}, func(s map[string]any) {
				deleteKey(s, "masterKeyLog")
			})
		}
		forEachObject(stream, []string{"tlsSettings"}, func(tls map[string]any) {
			for key, raw := range tls {
				if !strings.EqualFold(key, "certificates") {
					continue
				}
				certs, ok := raw.([]any)
				if !ok {
					continue
				}
				kept := make([]any, 0, len(certs))
				for _, item := range certs {
					cert, ok := item.(map[string]any)
					if !ok {
						kept = append(kept, item)
						continue
					}
					deleteKey(cert, "certificateFile")
					deleteKey(cert, "keyFile")
					if hasKey(cert, "certificate") {
						kept = append(kept, cert)
					}
				}
				tls[key] = kept
			}
		})
	})
}

var forbiddenSockoptFields = []string{"interface", "mark", "tproxy", "customSockopt", "bindAddress", "bindPort"}

func sanitizeSockopt(sockopt map[string]any) {
	for _, field := range forbiddenSockoptFields {
		deleteKey(sockopt, field)
	}
}

// dropOutboundSocketOverrides removes low-level socket and local-interface
// bindings from every outbound (including nested XHTTP downloadSettings / extra
// and tlsSettings.echSockopt):
//   - sendThrough: binds the outbound dialer to a local IP or Unix socket path;
//   - streamSettings.{dsSettings,xdriveSettings,masqueSettings}: disallowed
//     transport settings (defense in depth alongside allowedTransports);
//   - sockopt / tlsSettings.echSockopt.{interface,mark,tproxy,customSockopt,bindAddress,bindPort}:
//     binds to a specific network interface, sets SO_MARK/tproxy, or invokes
//     arbitrary setsockopt syscalls.
//
// sockopt.dialerProxy is preserved so provider configs can chain outbounds.
func dropOutboundSocketOverrides(cfg map[string]any) {
	forEachObject(cfg, []string{"outbounds", "[]"}, func(outbound map[string]any) {
		deleteKey(outbound, "sendThrough")
	})
	forEachStreamSettings(cfg, func(stream map[string]any) {
		for _, key := range []string{"dsSettings", "xdriveSettings", "masqueSettings"} {
			deleteKey(stream, key)
		}
		forEachObject(stream, []string{"sockopt"}, sanitizeSockopt)
		forEachObject(stream, []string{"tlsSettings", "echSockopt"}, sanitizeSockopt)
	})
}

// dropFinalmaskPortMapping removes "portMapping" from the settings of every
// finalmask of every outbound (including nested XHTTP downloadSettings / extra).
//
// The realm mask can ask the user's router for a port mapping (UPnP or
// NAT-PMP) when the transport starts. That opens a port on the router, from
// the internet, that forwards to the phone's UDP socket, and discovering the
// gateway is itself traffic on the local network. The mapping outlives the
// connection for its lifetime and is the provider's choice, not the user's.
// The realm mask keeps working without it.
func dropFinalmaskPortMapping(cfg map[string]any) {
	forEachStreamSettings(cfg, func(stream map[string]any) {
		for _, layer := range []string{"tcp", "udp"} {
			forEachObject(stream, []string{"finalmask", layer, "[]", "settings"}, func(settings map[string]any) {
				deleteKey(settings, "portMapping")
			})
		}
	})
}

// dropRoutingHazards removes provider-controlled side effects from the routing
// block:
//   - routing.script: executes a provider-supplied Lua script on every
//     connection (CPU/memory DoS risk under iOS's 50 MB limit);
//   - routing.rules[].webhook: sends direct HTTP POSTs outside xray's routing
//     (leaking metadata of direct/bypassed traffic from the user's real IP) and
//     supports unix: socket URLs for local IPC / SSRF.
func dropRoutingHazards(cfg map[string]any) {
	forEachObject(cfg, []string{"routing"}, func(routing map[string]any) {
		deleteKey(routing, "script")
	})
	forEachObject(cfg, []string{"routing", "rules", "[]"}, func(rule map[string]any) {
		deleteKey(rule, "webhook")
	})
}

// forceProxyOptIn reads the top-level opt-in of the provider config, which the
// app sets when the user asks that nothing but the proxy carries the traffic.
// It MUST run before dedupeFoldedKeys: every key matching "forceProxy" under
// Unicode case folding is inspected and removed, any null or non-boolean value
// is an error, and if multiple spellings disagree (e.g. a provider's
// "ForceProxy": false alongside the app's "forceProxy": true) any true wins
// (fail-closed).
func forceProxyOptIn(cfg map[string]any) (bool, error) {
	var keys []string
	for k := range cfg {
		if strings.EqualFold(k, "forceProxy") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	enabled := false
	for _, k := range keys {
		raw := cfg[k]
		delete(cfg, k)
		on, ok := raw.(bool)
		if !ok {
			return false, fmt.Errorf("harden config: %s is %v, not true or false", k, raw)
		}
		if on {
			enabled = true
		}
	}
	return enabled, nil
}

// forceRoutingThroughProxy makes every route of a config that opted in leave
// through its proxy outbound.
//
// The core cannot tell a rule the provider wrote from one the app added: RU
// bypass, LAN bypass and custom rules are "direct" rules in the same list (see
// README). The opt-in is the user saying they trust none of them, so every rule
// that names a direct outbound is sent to the proxy, a balancer that could
// select one is replaced, and the proxy moves to the front: xray sends what no
// rule matched to the first outbound, and that must not be a direct one.
// Rules to the blackhole or to the DNS outbound stay: they do not send anything
// out with the real address.
//
// A config with no proxy outbound is refused: a start that cannot keep the
// traffic in the tunnel must not look like one that does.
func forceRoutingThroughProxy(cfg map[string]any) error {
	rawOutbounds, _ := getFold(cfg, "outbounds")
	outbounds, ok := rawOutbounds.([]any)
	if !ok || len(outbounds) == 0 {
		return fmt.Errorf("harden config: forceProxy is set but the config has no outbounds")
	}

	direct := map[string]bool{}
	taken := map[string]bool{}
	for _, raw := range outbounds {
		o, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := stringFold(o, "tag")
		if tag == "" {
			continue
		}
		taken[tag] = true
		if isDirectProtocol(o) {
			direct[tag] = true
		}
	}

	proxy, proxyAt := pickProxyOutbound(outbounds)
	if proxy == nil {
		return fmt.Errorf("harden config: forceProxy is set but the config has no outbound to proxy through")
	}
	proxyTag, _ := stringFold(proxy, "tag")
	if proxyTag == "" {
		// A rule can only name an outbound by its tag. The proxy stays the
		// default route even untagged, but the rewritten rules need a name.
		proxyTag = OutboundTag
		for n := 2; taken[proxyTag]; n++ {
			proxyTag = fmt.Sprintf("%s-%d", OutboundTag, n)
		}
		proxy["tag"] = proxyTag
		taken[proxyTag] = true
	}

	if proxyAt != 0 {
		copy(outbounds[1:proxyAt+1], outbounds[:proxyAt])
		outbounds[0] = proxy
	}

	hardenDNSOutboundsForForceProxy(outbounds, proxyTag)
	if err := hardenDNSServersForForceProxy(cfg); err != nil {
		return err
	}

	rawRouting, _ := getFold(cfg, "routing")
	routing, ok := rawRouting.(map[string]any)
	if !ok {
		return nil
	}
	rawRules, _ := getFold(routing, "rules")
	rules, ok := rawRules.([]any)
	if !ok {
		return nil
	}
	balancers := indexBalancers(routing)
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if tag, ok := stringFold(rule, "outboundTag"); ok && direct[tag] && tag != proxyTag {
			deleteKey(rule, "outboundTag")
			rule["outboundTag"] = proxyTag
		}
		if tag, ok := stringFold(rule, "balancerTag"); ok && balancerMapReachesDirect(balancers, tag, direct) {
			deleteKey(rule, "balancerTag")
			deleteKey(rule, "outboundTag")
			rule["outboundTag"] = proxyTag
		}
	}
	return nil
}

// hardenDNSOutboundsForForceProxy prevents a dns outbound from dialing an
// upstream directly outside the proxy (via rewriteServer, legacy
// nonIPQuery:"skip", rules with action:"direct", or own-link fallback).
// A/AAAA queries continue to be hijacked to xray's DNS client, and non-IP
// queries are rejected locally without dialing.
func hardenDNSOutboundsForForceProxy(outbounds []any, proxyTag string) {
	for _, raw := range outbounds {
		o, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		proto, _ := stringFold(o, "protocol")
		if !strings.EqualFold(proto, "dns") {
			continue
		}
		if rawSettings, ok := getFold(o, "settings"); ok {
			if settings, ok := rawSettings.(map[string]any); ok {
				for _, field := range []string{
					"address", "port", "network",
					"rewriteAddress", "rewritePort", "rewriteNetwork",
					"rules", "nonIPQuery", "blockTypes",
				} {
					deleteKey(settings, field)
				}
			}
		}
		sockopt := objectFold(objectFold(o, "streamSettings"), "sockopt")
		deleteKey(sockopt, "dialerProxy")
		sockopt["dialerProxy"] = proxyTag
	}
}

// hardenDNSServersForForceProxy rewrites +local DNS servers (which bypass
// xray's router and dial directly from the device) to their proxied equivalents
// and removes local-only servers (localhost, quic+local, etc.). If a dns block
// is present and no proxied server remains, it fails closed because xray's
// app/dns silently adds a localhost client when servers is empty.
func hardenDNSServersForForceProxy(cfg map[string]any) error {
	rawDNS, ok := getFold(cfg, "dns")
	if !ok || rawDNS == nil {
		return nil
	}
	dnsObj, ok := rawDNS.(map[string]any)
	if !ok {
		return nil
	}
	var serversKey string
	for k := range dnsObj {
		if strings.EqualFold(k, "servers") {
			serversKey = k
			break
		}
	}
	if serversKey == "" {
		return fmt.Errorf("harden config: forceProxy is set and dns block has no servers")
	}
	servers, ok := dnsObj[serversKey].([]any)
	if !ok {
		return fmt.Errorf("harden config: forceProxy is set and dns.servers is not a list")
	}

	kept := make([]any, 0, len(servers))
	for _, item := range servers {
		switch s := item.(type) {
		case string:
			rewritten, keep := rewriteForceProxyDNSAddr(s)
			if keep {
				kept = append(kept, rewritten)
			}
		case map[string]any:
			var addrKey string
			for k := range s {
				if strings.EqualFold(k, "address") {
					addrKey = k
					break
				}
			}
			if addrKey == "" {
				continue
			}
			addrStr, ok := s[addrKey].(string)
			if !ok {
				continue
			}
			rewritten, keep := rewriteForceProxyDNSAddr(addrStr)
			if keep {
				s[addrKey] = rewritten
				kept = append(kept, s)
			}
		}
	}
	if len(kept) == 0 {
		return fmt.Errorf("harden config: forceProxy is set and dns.servers has no proxied server left")
	}
	dnsObj[serversKey] = kept
	return nil
}

// rewriteForceProxyDNSAddr converts a direct-dialing +local DNS URL into its
// router-dispatched form when xray supports one, or reports keep=false for
// local-only resolvers (localhost, quic+local, udp+local, etc.).
func rewriteForceProxyDNSAddr(addr string) (string, bool) {
	trimmed := strings.TrimSpace(addr)
	if strings.EqualFold(trimmed, "localhost") {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" {
		return addr, true
	}
	lowerScheme := strings.ToLower(u.Scheme)
	if !strings.HasSuffix(lowerScheme, "+local") {
		return addr, true
	}
	base := strings.TrimSuffix(lowerScheme, "+local")
	switch base {
	case "https", "h2c", "tcp":
		return base + trimmed[len(u.Scheme):], true
	default:
		// quic+local, udp+local, etc. have no proxied equivalent in xray.
		return "", false
	}
}

// stringFold reads the string stored in m under name, ignoring the case of the
// key as every reading of a provider key does.
func stringFold(m map[string]any, name string) (string, bool) {
	raw, ok := getFold(m, name)
	if !ok {
		return "", false
	}
	s, ok := raw.(string)
	return s, ok
}

// isDirectProtocol reports whether an outbound dials the destination itself,
// so the traffic leaves with the address of the PC.
func isDirectProtocol(outbound map[string]any) bool {
	proto, _ := stringFold(outbound, "protocol")
	switch strings.ToLower(proto) {
	case "freedom", "direct":
		return true
	}
	return false
}

// isProxyProtocol reports whether an outbound carries the traffic somewhere
// else, as opposed to a direct, blackhole or DNS one.
func isProxyProtocol(outbound map[string]any) bool {
	proto, _ := stringFold(outbound, "protocol")
	switch strings.ToLower(proto) {
	case "", "freedom", "direct", "blackhole", "block", "dns":
		return false
	}
	return true
}

// pickProxyOutbound chooses the outbound the opt-in sends everything through:
// the first outbound when it is a proxy (where xray sends unmatched traffic
// anyway), otherwise the one tagged "proxy", otherwise the first proxy.
func pickProxyOutbound(outbounds []any) (map[string]any, int) {
	if first, ok := outbounds[0].(map[string]any); ok && isProxyProtocol(first) {
		return first, 0
	}
	for i, raw := range outbounds {
		o, ok := raw.(map[string]any)
		if !ok || !isProxyProtocol(o) {
			continue
		}
		if tag, _ := stringFold(o, "tag"); tag == OutboundTag {
			return o, i
		}
	}
	for i, raw := range outbounds {
		if o, ok := raw.(map[string]any); ok && isProxyProtocol(o) {
			return o, i
		}
	}
	return nil, 0
}

// indexBalancers maps balancer tag -> balancer object once so
// forceRoutingThroughProxy checks rules in O(rules + balancers) instead of
// scanning all balancers for every rule.
func indexBalancers(routing map[string]any) map[string]map[string]any {
	rawBalancers, _ := getFold(routing, "balancers")
	balancers, ok := rawBalancers.([]any)
	if !ok || len(balancers) == 0 {
		return nil
	}
	byTag := make(map[string]map[string]any, len(balancers))
	for _, raw := range balancers {
		b, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := stringFold(b, "tag")
		if _, exists := byTag[tag]; !exists {
			byTag[tag] = b
		}
	}
	return byTag
}

// balancerMapReachesDirect reports whether the balancer with the given tag
// could send traffic to a direct outbound, by a selector (a prefix match, as
// xray selects) or by its fallback.
func balancerMapReachesDirect(balancers map[string]map[string]any, tag string, direct map[string]bool) bool {
	b, ok := balancers[tag]
	if !ok {
		// No such balancer: xray fails to route such a rule, it cannot reach direct.
		return false
	}
	if fallback, ok := stringFold(b, "fallbackTag"); ok && direct[fallback] {
		return true
	}
	for _, selector := range selectorList(b) {
		for d := range direct {
			if strings.HasPrefix(d, selector) {
				return true
			}
		}
	}
	return false
}

// selectorList reads a balancer selector, which xray accepts as a list or as
// one comma-separated string.
func selectorList(balancer map[string]any) []string {
	raw, ok := getFold(balancer, "selector")
	if !ok {
		return nil
	}
	switch v := raw.(type) {
	case string:
		return strings.Split(v, ",")
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// dropDNSHazards removes dns.script (provider Lua execution on every lookup)
// and dns.useSystemHosts (reading the device's /etc/hosts file from disk).
func dropDNSHazards(cfg map[string]any) {
	forEachObject(cfg, []string{"dns"}, func(dns map[string]any) {
		deleteKey(dns, "script")
		deleteKey(dns, "useSystemHosts")
	})
}

// validateRulePaths refuses ext:, ext-ip:, ext-domain: and ext-site: geodata
// tokens anywhere xray calls geodata.ParseDomainRule(s) or ParseIPRules: those
// prefixes pass an arbitrary relative or absolute path (including "../") to
// filesystem.OpenAsset.
func validateRulePaths(cfg map[string]any) error {
	var firstErr error
	checkField := func(obj map[string]any, fields ...string) {
		for _, field := range fields {
			if firstErr != nil {
				return
			}
			if raw, ok := getFold(obj, field); ok {
				firstErr = checkRuleList(raw)
			}
		}
	}

	forEachObject(cfg, []string{"routing", "rules", "[]"}, func(rule map[string]any) {
		checkField(rule, "domain", "domains", "ip", "sourceIP", "source")
	})
	forEachObject(cfg, []string{"dns", "servers", "[]"}, func(srv map[string]any) {
		checkField(srv, "domains", "expectedIPs", "expectIPs", "unexpectedIPs")
	})
	forEachObject(cfg, []string{"dns", "hosts"}, func(hosts map[string]any) {
		for key := range hosts {
			if firstErr != nil {
				return
			}
			firstErr = checkRuleToken(key)
		}
	})
	forEachObject(cfg, []string{"outbounds", "[]", "settings", "rules", "[]"}, func(rule map[string]any) {
		checkField(rule, "domain")
	})
	return firstErr
}

func checkRuleList(raw any) error {
	switch v := raw.(type) {
	case string:
		for _, part := range strings.Split(v, ",") {
			if err := checkRuleToken(part); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if err := checkRuleToken(s); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func checkRuleToken(tok string) error {
	s := strings.TrimSpace(tok)
	for strings.HasPrefix(s, "!") {
		s = strings.TrimSpace(s[1:])
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"ext:", "ext-ip:", "ext-domain:", "ext-site:"} {
		if strings.HasPrefix(lower, prefix) {
			return fmt.Errorf("harden config: external geodata rule %q is not allowed", tok)
		}
	}
	return nil
}

// validateNoEnvRefs refuses xray's "env:VAR" address and port expansion
// (infra/conf/common.go) anywhere in outbounds, dns or routing so a provider
// config cannot read process environment variables or smuggle addresses past
// validation.
func validateNoEnvRefs(cfg map[string]any) error {
	var firstErr error
	setErr := func(err error) {
		if firstErr == nil && err != nil {
			firstErr = err
		}
	}

	// Outbound settings and streamSettings can carry Address/Port/PortList at
	// several nesting levels (vnext, servers, downloadSettings, dns rules).
	forEachObject(cfg, []string{"outbounds", "[]"}, func(outbound map[string]any) {
		if firstErr != nil {
			return
		}
		if raw, ok := getFold(outbound, "settings"); ok {
			setErr(walkNoEnvFields(raw, 0))
		}
		if raw, ok := getFold(outbound, "streamSettings"); ok {
			setErr(walkNoEnvFields(raw, 0))
		}
	})
	if firstErr != nil {
		return firstErr
	}

	// Routing rules accept PortList in port and sourcePort.
	forEachObject(cfg, []string{"routing", "rules", "[]"}, func(rule map[string]any) {
		if firstErr != nil {
			return
		}
		for _, field := range []string{"port", "sourcePort"} {
			if raw, ok := getFold(rule, field); ok {
				if s, ok := raw.(string); ok && strings.Contains(s, "env:") {
					setErr(fmt.Errorf("harden config: env: reference in routing.%s is not allowed", field))
					return
				}
			}
		}
	})
	if firstErr != nil {
		return firstErr
	}

	// DNS block: servers (string or object), clientIp, hosts values.
	forEachObject(cfg, []string{"dns"}, func(dns map[string]any) {
		if firstErr != nil {
			return
		}
		if s, ok := stringFold(dns, "clientIp"); ok && strings.HasPrefix(s, "env:") {
			setErr(fmt.Errorf("harden config: env: reference in dns.clientIp is not allowed"))
			return
		}
		if rawServers, ok := getFold(dns, "servers"); ok {
			if servers, ok := rawServers.([]any); ok {
				for _, item := range servers {
					switch v := item.(type) {
					case string:
						if strings.HasPrefix(v, "env:") {
							setErr(fmt.Errorf("harden config: env: reference in dns.servers is not allowed"))
							return
						}
					case map[string]any:
						for _, field := range []string{"address", "clientIp"} {
							if s, ok := stringFold(v, field); ok && strings.HasPrefix(s, "env:") {
								setErr(fmt.Errorf("harden config: env: reference in dns.servers.%s is not allowed", field))
								return
							}
						}
					}
				}
			}
		}
		if rawHosts, ok := getFold(dns, "hosts"); ok {
			if hosts, ok := rawHosts.(map[string]any); ok {
				for _, val := range hosts {
					switch v := val.(type) {
					case string:
						if strings.HasPrefix(v, "env:") {
							setErr(fmt.Errorf("harden config: env: reference in dns.hosts is not allowed"))
							return
						}
					case []any:
						for _, elem := range v {
							if s, ok := elem.(string); ok && strings.HasPrefix(s, "env:") {
								setErr(fmt.Errorf("harden config: env: reference in dns.hosts is not allowed"))
								return
							}
						}
					}
				}
			}
		}
	})
	return firstErr
}

const maxEnvWalkDepth = 12

func walkNoEnvFields(node any, depth int) error {
	if depth > maxEnvWalkDepth {
		return nil
	}
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if s, ok := val.(string); ok {
				switch {
				case strings.EqualFold(k, "address"),
					strings.EqualFold(k, "rewriteAddress"),
					strings.EqualFold(k, "server"),
					strings.EqualFold(k, "clientIp"):
					if strings.HasPrefix(s, "env:") {
						return fmt.Errorf("harden config: env: reference in %s is not allowed", k)
					}
				case strings.EqualFold(k, "port"),
					strings.EqualFold(k, "rewritePort"),
					strings.EqualFold(k, "qType"):
					if strings.Contains(s, "env:") {
						return fmt.Errorf("harden config: env: reference in %s is not allowed", k)
					}
				}
			}
			if err := walkNoEnvFields(val, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := walkNoEnvFields(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// clampResourceLimits bounds provider-supplied per-connection bufferSize and
// fakedns poolSize to prevent memory exhaustion (critical on iOS's 50 MB
// Jetsam budget). An unset bufferSize is left untouched so xray keeps its
// arm64 default of 4 KB; negative/zero values (which disable xray's buffer
// size limit) are removed so the default applies.
func clampResourceLimits(cfg map[string]any) {
	forEachObject(cfg, []string{"policy", "levels"}, func(levels map[string]any) {
		for _, rawLevel := range levels {
			level, ok := rawLevel.(map[string]any)
			if !ok {
				continue
			}
			for k, rawVal := range level {
				if !strings.EqualFold(k, "bufferSize") {
					continue
				}
				n, ok := rawVal.(float64)
				if !ok {
					continue
				}
				if n <= 0 {
					delete(level, k)
				} else if n > float64(maxPolicyBufferSizeKB) {
					level[k] = float64(maxPolicyBufferSizeKB)
				}
			}
		}
	})

	clampPool := func(fd map[string]any) {
		for k, rawVal := range fd {
			if !strings.EqualFold(k, "poolSize") {
				continue
			}
			n, ok := rawVal.(float64)
			if !ok {
				continue
			}
			if n < 0 {
				delete(fd, k)
			} else if n > float64(maxFakeDNSPoolSize) {
				fd[k] = float64(maxFakeDNSPoolSize)
			}
		}
	}
	if rawFD, ok := getFold(cfg, "fakedns"); ok {
		switch v := rawFD.(type) {
		case map[string]any:
			clampPool(v)
		case []any:
			for _, item := range v {
				if fd, ok := item.(map[string]any); ok {
					clampPool(fd)
				}
			}
		}
	}
}

// forEachStreamSettings calls visit on every streamSettings of every outbound
// and recursively on any nested downloadSettings inside xhttpSettings /
// splithttpSettings (including inside their "extra" block).
func forEachStreamSettings(cfg map[string]any, visit func(map[string]any)) {
	forEachObject(cfg, []string{"outbounds", "[]", "streamSettings"}, func(stream map[string]any) {
		_ = walkStreamSettings(stream, 0, func(s map[string]any) error {
			visit(s)
			return nil
		})
	})
}

// allowedOutboundProtocols matches the outbound protocols listed in distro.go
// (including xray's built-in aliases "direct" for freedom and "block" for
// blackhole). infra/conf/serial links every protocol in xray regardless of
// distro.go, so anything not listed here — such as wireguard (which defaults
// to creating a kernel TUN when privileged), masque, loopback, or a protocol
// added in a future xray release — is refused before Build().
var allowedOutboundProtocols = map[string]bool{
	"vless":       true,
	"vmess":       true,
	"trojan":      true,
	"shadowsocks": true,
	"hysteria":    true,
	"socks":       true,
	"http":        true,
	"freedom":     true,
	"direct":      true,
	"blackhole":   true,
	"block":       true,
	"dns":         true,
}

// allowedTransports matches the stream transports listed in distro.go. Both
// streamSettings.network and its alias streamSettings.method are checked
// against it, blocking transports such as xdrive (whose "local" service reads
// and writes arbitrary directories on disk), masque, or future transports.
var allowedTransports = map[string]bool{
	"":            true,
	"tcp":         true,
	"raw":         true,
	"ws":          true,
	"websocket":   true,
	"grpc":        true,
	"httpupgrade": true,
	"xhttp":       true,
	"splithttp":   true,
	"kcp":         true,
	"mkcp":        true,
	"hysteria":    true,
}

// allowedSecurities are the streamSettings.security values the client uses.
var allowedSecurities = map[string]bool{
	"":        true,
	"none":    true,
	"tls":     true,
	"reality": true,
}

// maxStreamDepth bounds recursive streamSettings nesting (e.g. XHTTP
// downloadSettings or extra.downloadSettings).
const maxStreamDepth = 4

// validateOutbounds rejects any outbound whose protocol, stream transport
// (network or method), or security is outside the allowlists above, including
// inside nested XHTTP downloadSettings / extra blocks.
func validateOutbounds(cfg map[string]any) error {
	var firstErr error
	forEachObject(cfg, []string{"outbounds", "[]"}, func(outbound map[string]any) {
		if firstErr != nil {
			return
		}
		rawProto, ok := getFold(outbound, "protocol")
		if !ok {
			firstErr = fmt.Errorf("harden config: outbound is missing protocol")
			return
		}
		proto, ok := rawProto.(string)
		if !ok || !allowedOutboundProtocols[strings.ToLower(proto)] {
			firstErr = fmt.Errorf("harden config: outbound protocol %v is not allowed", rawProto)
			return
		}
		if rawStream, ok := getFold(outbound, "streamSettings"); ok {
			if stream, ok := rawStream.(map[string]any); ok {
				firstErr = walkStreamSettings(stream, 0, validateStreamSettings)
			}
		}
	})
	return firstErr
}

func validateStreamSettings(stream map[string]any) error {
	for _, field := range []string{"network", "method"} {
		if raw, ok := getFold(stream, field); ok && raw != nil {
			s, ok := raw.(string)
			if !ok || !allowedTransports[strings.ToLower(s)] {
				return fmt.Errorf("harden config: stream %s %v is not allowed", field, raw)
			}
		}
	}
	if raw, ok := getFold(stream, "security"); ok && raw != nil {
		s, ok := raw.(string)
		if !ok || !allowedSecurities[strings.ToLower(s)] {
			return fmt.Errorf("harden config: stream security %v is not allowed", raw)
		}
	}
	return nil
}

// walkStreamSettings calls visit on stream and recursively on any nested
// StreamConfig reachable through xhttpSettings/splithttpSettings
// (downloadSettings and extra).
func walkStreamSettings(stream map[string]any, depth int, visit func(map[string]any) error) error {
	if depth > maxStreamDepth {
		return fmt.Errorf("harden config: streamSettings nesting exceeds %d", maxStreamDepth)
	}
	if err := visit(stream); err != nil {
		return err
	}
	for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
		raw, ok := getFold(stream, key)
		if !ok {
			continue
		}
		split, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if err := walkSplitHTTPConfig(split, depth, visit); err != nil {
			return err
		}
	}
	return nil
}

func walkSplitHTTPConfig(split map[string]any, depth int, visit func(map[string]any) error) error {
	if rawDL, ok := getFold(split, "downloadSettings"); ok {
		if dl, ok := rawDL.(map[string]any); ok {
			if err := walkStreamSettings(dl, depth+1, visit); err != nil {
				return err
			}
		}
	}
	// SplitHTTPConfig.Build() unmarshals "extra" into a fresh SplitHTTPConfig
	// that can itself carry downloadSettings (and another extra).
	if rawExtra, ok := getFold(split, "extra"); ok {
		if extra, ok := rawExtra.(map[string]any); ok {
			if depth+1 > maxStreamDepth {
				return fmt.Errorf("harden config: streamSettings nesting exceeds %d", maxStreamDepth)
			}
			if err := walkSplitHTTPConfig(extra, depth+1, visit); err != nil {
				return err
			}
		}
	}
	return nil
}

// getFold looks up name in m ignoring case.
func getFold(m map[string]any, name string) (any, bool) {
	for key, val := range m {
		if strings.EqualFold(key, name) {
			return val, true
		}
	}
	return nil, false
}

// forEachObject calls visit for every JSON object reached from node by
// following path. A path element is an object key, matched ignoring case, or
// "[]", which steps into each element of a list. A node of any other shape
// ends that branch of the walk: xray rejects such configs anyway.
func forEachObject(node any, path []string, visit func(map[string]any)) {
	if len(path) == 0 {
		if object, ok := node.(map[string]any); ok {
			visit(object)
		}
		return
	}
	step, rest := path[0], path[1:]
	if step == "[]" {
		list, _ := node.([]any)
		for _, item := range list {
			forEachObject(item, rest, visit)
		}
		return
	}
	object, _ := node.(map[string]any)
	for key, child := range object {
		if strings.EqualFold(key, step) {
			forEachObject(child, rest, visit)
		}
	}
}
