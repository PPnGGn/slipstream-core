package core

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// proxyTarget is a web server on loopback that answers every request with a
// fixed text, the place the traffic of the tests is sent to.
func proxyTarget(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "reached the target")
	}))
	t.Cleanup(s.Close)
	return s
}

// getThroughHTTPProxy sends one GET to target through the HTTP proxy at addr.
func getThroughHTTPProxy(t *testing.T, addr string, target *httptest.Server) (*http.Response, error) {
	t.Helper()
	proxyURL, err := url.Parse("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
	return client.Get(target.URL + "/")
}

// getThroughSOCKS5 sends one GET to target through the SOCKS5 proxy at addr,
// speaking the protocol by hand: no authentication, CONNECT to an IPv4 address.
func getThroughSOCKS5(t *testing.T, addr string, target *httptest.Server) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := c.Write([]byte{5, 1, 0}); err != nil { // version 5, one method: none
		t.Fatalf("greeting: %v", err)
	}
	choice := make([]byte, 2)
	if _, err := io.ReadFull(c, choice); err != nil || choice[0] != 5 || choice[1] != 0 {
		t.Fatalf("method choice = %v, %v; want 5, 0 (no authentication)", choice, err)
	}

	dst := target.Listener.Addr().(*net.TCPAddr)
	request := append([]byte{5, 1, 0, 1}, dst.IP.To4()...) // CONNECT, IPv4
	request = append(request, byte(dst.Port>>8), byte(dst.Port))
	if _, err := c.Write(request); err != nil {
		t.Fatalf("connect request: %v", err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		t.Fatalf("connect reply = %v, %v; want success (0)", reply, err)
	}

	if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", dst); err != nil {
		t.Fatalf("write request: %v", err)
	}
	raw, _ := io.ReadAll(c)
	return string(raw)
}

// StartProxy runs xray with one mixed inbound on loopback and no tunnel: the
// way of Windows without the driver, where the system sends its web traffic to
// a proxy. The same port serves HTTP and SOCKS5.
func TestStartProxyCarriesHTTPAndSOCKS5(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	target := proxyTarget(t)

	addr, err := StartProxy(freedomConfig, "")
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}

	resp, err := getThroughHTTPProxy(t, addr, target)
	if err != nil {
		t.Fatalf("GET through the HTTP proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "reached the target" {
		t.Errorf("HTTP: status %d, body %q", resp.StatusCode, body)
	}

	if got := getThroughSOCKS5(t, addr, target); !strings.Contains(got, "reached the target") {
		t.Errorf("SOCKS5: response %q does not carry the target's answer", got)
	}
}

// The proxy has no password, so any program on the PC can use it: it listens on
// loopback only, never on the network, and the port goes away with the session.
func TestStartProxyListensOnLoopbackAndStopClosesThePort(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })

	addr, err := StartProxy(freedomConfig, "")
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("StartProxy returned %q, want a 127.0.0.1 address", addr)
	}
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("the port does not answer while the session runs: %v", err)
	}
	c.Close()

	if err := Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	nothingRuns(t)
	if c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		c.Close()
		t.Errorf("%s still answers after Stop", addr)
	}
}

// The inbound carries the tag "socks", which the rules written for the tunnel
// refer to: a rule that sends "socks" to a black hole must catch this traffic.
func TestStartProxyTrafficCarriesTheSocksTag(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	target := proxyTarget(t)
	config := `{
		"outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
		"routing": {"rules": [{"type": "field", "inboundTag": ["socks"], "outboundTag": "block"}]}
	}`
	addr, err := StartProxy(config, "")
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	resp, err := getThroughHTTPProxy(t, addr, target)
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && string(body) == "reached the target" {
			t.Fatal("the rule for the inbound tag \"socks\" did not catch the proxy's traffic")
		}
	}
}

func TestStartProxyRefusedWhileASessionRuns(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	first, err := StartProxy(freedomConfig, "")
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	if _, err := StartProxy(freedomConfig, ""); !errors.Is(err, errSessionRunning) {
		t.Fatalf("a second StartProxy = %v, want errSessionRunning", err)
	}
	// The refused call left the first session alone.
	c, err := net.DialTimeout("tcp", first, 2*time.Second)
	if err != nil {
		t.Fatalf("the running session was disturbed: %v", err)
	}
	c.Close()
}

// A start that fails leaves nothing running, and the next one works.
func TestStartProxyWithABrokenConfigLeavesNothing(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	if addr, err := StartProxy("not json", ""); err == nil {
		t.Fatalf("StartProxy with a broken config returned %q and no error", addr)
	}
	nothingRuns(t)
	if _, err := StartProxy(freedomConfig, ""); err != nil {
		t.Fatalf("StartProxy after a failed start: %v", err)
	}
}

// The port is chosen by asking the system for a free one and closing it again,
// so another program may take it before xray does. Then the start is tried with
// another port instead of failing.
func TestStartProxyTriesAnotherPortWhenTheFirstIsTaken(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })

	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	takenPort := taken.Addr().(*net.TCPAddr).Port

	freeAfter, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	ports := []int{takenPort, freeAfter}
	old := pickProxyPort
	pickProxyPort = func() (int, error) {
		p := ports[0]
		ports = ports[1:]
		return p, nil
	}
	t.Cleanup(func() { pickProxyPort = old })

	addr, err := StartProxy(freedomConfig, "")
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	if want := fmt.Sprintf("127.0.0.1:%d", freeAfter); addr != want {
		t.Errorf("StartProxy = %q, want %q (the second port)", addr, want)
	}
}

// A config that cannot be built is not a reason to try other ports: the error
// comes back at once and the port is asked for once.
func TestStartProxyDoesNotRetryAConfigError(t *testing.T) {
	t.Cleanup(func() { _ = Stop() })
	asked := 0
	old := pickProxyPort
	pickProxyPort = func() (int, error) { asked++; return old() }
	t.Cleanup(func() { pickProxyPort = old })

	if _, err := StartProxy("not json", ""); err == nil {
		t.Fatal("StartProxy with a broken config succeeded")
	}
	if asked != 1 {
		t.Errorf("the port was chosen %d times for a config that cannot work, want 1", asked)
	}
}
