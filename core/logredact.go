package core

import (
	"regexp"
	"strings"
	"sync"
)

type redactPattern struct {
	re   *regexp.Regexp
	with string
}

// destinationPatterns compiles the log-redaction regexes lazily on first use
// so processes/tests that never redact pay zero startup cost.
//
// Patterns are tried in order:
//   - URL with scheme (net/http errors from XHTTP/WS/DoH/Unix carry full host+path),
//   - network-prefixed destination ("tcp:example.com:443", "unix:/tmp/a.sock"),
//   - bracketed IPv6 with optional %zone and port,
//   - IPv4 with or without port,
//   - host:port (including underscore SRV/DMARC labels),
//   - bare hostnames in DNS lookup / net.AddrError / TLS verification messages,
//   - x509 certificate hostname lists.
//
// A bare IPv6 address is not matched: its shape is that of a time ("21:06:33"),
// and tun2socks always writes it in brackets.
var destinationPatterns = sync.OnceValue(func() []redactPattern {
	const hostLabel = `[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?`
	const fqdn = hostLabel + `(?:\.` + hostLabel + `)+`
	return []redactPattern{
		{regexp.MustCompile(`\b(https?|wss?|quic|h2c|doh|https\+local|http\+unix)://[^\s"'<>)\]]*[^\s"'<>)\]:,.;]`), "${1}://<addr>"},
		{regexp.MustCompile(`(^|[^\w+])(tcp|udp|unix):(?:\[[0-9A-Fa-f:.]+(?:%[^\s\]]+)?\]|[^\s:,>)\]]+)(?::\d{1,5})?`), "${1}${2}:<addr>"},
		{regexp.MustCompile(`\[[0-9A-Fa-f]*:[0-9A-Fa-f:.]*(?:%[^\s\]]+)?\](?::\d{1,5})?`), "<addr>"},
		{regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`), "<addr>"},
		{regexp.MustCompile(`\b` + fqdn + `:\d{1,5}\b`), "<addr>"},
		{regexp.MustCompile(`\b(lookup|address|for host|resolve)\s+` + fqdn), "${1} <addr>"},
		{regexp.MustCompile(`(certificate is valid for )[^\r\n]+`), "${1}<addr>"},
	}
})

// needsRedaction is a cheap ASCII prefilter: every destination pattern
// requires at least one '.', ':', or '/', or the x509 phrase.
func needsRedaction(line string) bool {
	return strings.ContainsAny(line, ".:/") || strings.Contains(line, "certificate is valid for ")
}

// redactDestinations replaces the addresses in a log line by "<addr>".
//
// The warnings of tun2socks and xray say where a connection was going
// ("[TCP] dial 93.184.216.34:443: refused", "dial tcp:example.com:443"). A
// release build logs warnings and errors and the app shows them in its log
// page, and where the user has been is not something the log of a VPN keeps.
// The rest of the line stays, so that the reason of a failure is still there.
// Debug builds are not redacted: they are for finding out what went wrong.
func redactDestinations(line string) string {
	if !needsRedaction(line) {
		return line
	}
	for _, p := range destinationPatterns() {
		line = p.re.ReplaceAllString(line, p.with)
	}
	return line
}

// releaseSafe is what a line looks like to the app: as it is in a debug build,
// without addresses otherwise.
func releaseSafe(line string, verbose bool) string {
	if verbose {
		return line
	}
	return redactDestinations(line)
}

// RedactForRelease strips destination hostnames, URLs and IPs from text when
// verbose logging is off (release builds), keeping error text readable for
// status messages and reconnect logs in platform wrappers.
func RedactForRelease(text string) string {
	return releaseSafe(text, verboseLogs.Load())
}
