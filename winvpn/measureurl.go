package winvpn

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// measureBlockedPrefixes are the IPv4 ranges that are not part of the
// internet even though Go counts them as global unicast: "this network"
// (0.0.0.0/8), carrier-grade NAT (100.64.0.0/10), the IETF protocol
// assignments (192.0.0.0/24), the benchmarking range (198.18.0.0/15) and the
// reserved 240.0.0.0/4. A measurement never has a reason to go there.
var measureBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// measureLocalSuffixes end names that resolve inside the PC or its network:
// mDNS (local), the default Windows domain (localdomain), the names home
// routers hand out (lan, home, home.arpa, internal, intranet, corp, private)
// and the loopback name itself.
var measureLocalSuffixes = []string{
	"localhost", "local", "localdomain", "lan", "home", "home.arpa",
	"internal", "intranet", "corp", "private",
}

// checkMeasureURL is the guard of "measure_delay": the service dials the URL of
// the app with its own rights (SYSTEM, for an installed service), so the URL
// must lead to the internet and nowhere else. A request to a service of the
// PC, or of its network, is the app pointing the service at something it could
// not reach itself.
//
// An address given as a number is judged by its range. A name is not resolved
// here: the measurement goes through the proxy, which resolves the server's
// name the way a real connection does, and resolving it twice would send the
// name to the local DNS too. Names that cannot lead outside, though, are
// recognisable without asking: one without a dot, or with a suffix of the
// local network, and one whose last label cannot be the end of a public name.
func checkMeasureURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("the url cannot be read: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("the url must be http or https")
	}
	if u.User != nil {
		return errors.New("the url must not carry a user name")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("the url must name a host")
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		return checkMeasureAddr(addr.Unmap())
	}
	return checkMeasureName(host)
}

// checkMeasureAddr refuses an address that is not on the internet, including
// the ones a browser reaches through an unusual spelling: the caller has
// already mapped an IPv4 address out of its IPv6 form.
func checkMeasureAddr(addr netip.Addr) error {
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("%s is not an address on the internet", addr)
	}
	for _, blocked := range measureBlockedPrefixes {
		if blocked.Contains(addr) {
			return fmt.Errorf("%s is not an address on the internet", addr)
		}
	}
	return nil
}

// checkMeasureName refuses a name that is local by its shape alone.
func checkMeasureName(host string) error {
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "" {
		return errors.New("the url must name a host")
	}
	if !strings.Contains(name, ".") {
		// A single label is resolved through NetBIOS, LLMNR or the DNS suffix
		// of whatever network the PC is on: it names something nearby.
		return fmt.Errorf("%q is a local name: the url must name a host on the internet", host)
	}
	for _, suffix := range measureLocalSuffixes {
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return fmt.Errorf("%q is a local name: the url must name a host on the internet", host)
		}
	}

	// The last label of a public name has a letter in it. A name whose last
	// label is only digits or hex is another spelling of an address (127.1,
	// 2130706433, 0x7f000001), which would slip past the check above.
	tld := name[strings.LastIndex(name, ".")+1:]
	letter := false
	for _, r := range tld {
		switch {
		case r >= 'a' && r <= 'z':
			letter = true
		case r >= '0' && r <= '9', r == '-':
		default:
			return fmt.Errorf("%q is not a host name", host)
		}
	}
	if !letter {
		return fmt.Errorf("%q is not a host name", host)
	}
	return nil
}

// checkMeasureHost validates a single host string (IP address or domain name)
// extracted from a measurement config's outbound or DNS server settings.
func checkMeasureHost(host string) error {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "env:") {
		return fmt.Errorf("env: reference %q is not allowed in measurement config", host)
	}
	// Strip IPv6 brackets if present.
	h := strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
	if addr, err := netip.ParseAddr(h); err == nil {
		return checkMeasureAddr(addr.Unmap())
	}
	return checkMeasureName(h)
}

// checkMeasureConfig refuses a measurement config whose outbound server or DNS
// server points at loopback, private/LAN/link-local/metadata addresses, local
// hostnames, or env: expansions. The service runs as SYSTEM, so checking only
// the probe URL is not enough: a socks/http/proxy outbound pointing at
// 127.0.0.1 or 169.254.169.254 would still make the service dial a local host.
func checkMeasureConfig(configJSON string) error {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil || cfg == nil {
		return errors.New("configJson must be a JSON object")
	}

	for key, val := range cfg {
		switch {
		case strings.EqualFold(key, "outbounds"):
			list, _ := val.([]any)
			for _, item := range list {
				o, ok := item.(map[string]any)
				if !ok {
					continue
				}
				for k, v := range o {
					if strings.EqualFold(k, "settings") || strings.EqualFold(k, "streamSettings") {
						if err := walkMeasureAddresses(v, 0); err != nil {
							return err
						}
					}
				}
			}
		case strings.EqualFold(key, "dns"):
			dnsObj, ok := val.(map[string]any)
			if !ok {
				continue
			}
			for k, v := range dnsObj {
				if !strings.EqualFold(k, "servers") {
					continue
				}
				servers, _ := v.([]any)
				for _, item := range servers {
					if err := checkMeasureDNSServer(item); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func walkMeasureAddresses(node any, depth int) error {
	if depth > 32 {
		return errors.New("outbound settings nested too deeply")
	}
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if s, ok := val.(string); ok {
				switch {
				case strings.EqualFold(k, "address") || strings.EqualFold(k, "rewriteAddress") || strings.EqualFold(k, "server"):
					if err := checkMeasureHost(s); err != nil {
						return fmt.Errorf("outbound %s: %w", k, err)
					}
				case strings.EqualFold(k, "endpoint"):
					host := s
					if h, _, err := net.SplitHostPort(strings.TrimSpace(s)); err == nil {
						host = h
					}
					if err := checkMeasureHost(host); err != nil {
						return fmt.Errorf("outbound %s: %w", k, err)
					}
				}
			}
			if err := walkMeasureAddresses(val, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := walkMeasureAddresses(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkMeasureDNSServer(item any) error {
	var addr string
	switch v := item.(type) {
	case string:
		addr = v
	case map[string]any:
		for k, raw := range v {
			if strings.EqualFold(k, "address") {
				addr, _ = raw.(string)
				break
			}
		}
	}
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" || strings.EqualFold(trimmed, "fakedns") || strings.EqualFold(trimmed, "localhost") {
		return nil
	}
	if strings.HasPrefix(trimmed, "env:") {
		return fmt.Errorf("dns server: env: reference is not allowed")
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return fmt.Errorf("dns server %q: %w", addr, err)
		}
		if host := u.Hostname(); host != "" {
			if err := checkMeasureHost(host); err != nil {
				return fmt.Errorf("dns server: %w", err)
			}
		}
		return nil
	}
	if err := checkMeasureHost(trimmed); err != nil {
		return fmt.Errorf("dns server: %w", err)
	}
	return nil
}
