package winvpn

import (
	"errors"
	"fmt"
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
