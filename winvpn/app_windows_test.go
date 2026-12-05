//go:build windows

package winvpn

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rpc sends one request over a new connection to the pipe and returns the
// answer line, as the app does.
func rpc(t *testing.T, pipe, method, params string) map[string]json.RawMessage {
	t.Helper()
	conn, err := DialPipe(pipe, 5*time.Second)
	if err != nil {
		t.Fatalf("DialPipe: %v", err)
	}
	defer conn.Close()
	if params == "" {
		params = "{}"
	}
	if _, err := fmt.Fprintf(conn, `{"id":1,"method":%q,"params":%s}`+"\n", method, params); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatalf("%s: read: %v", method, err)
	}
	var reply map[string]json.RawMessage
	if err := json.Unmarshal(line, &reply); err != nil {
		t.Fatalf("%s: reply %q: %v", method, line, err)
	}
	return reply
}

// The whole service with nothing replaced: the real core behind the real pipe.
// The app starts a System Proxy session, sends a request through the proxy to a
// server of the test, and stops.
func TestAppRunsASystemProxySessionOverThePipe(t *testing.T) {
	p := pathsUnder(filepath.Join(t.TempDir(), "Slipstream"))
	pipe := uniquePipe()
	app, err := Start(Options{Paths: p, PipeName: pipe})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = app.Close()
		}
	})

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "through the service")
	}))
	defer target.Close()

	reply := rpc(t, pipe, "start", fmt.Sprintf(`{"mode":"system_proxy","configJson":%q}`, `{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}`))
	if reply["error"] != nil {
		t.Fatalf("start: %s", reply["error"])
	}
	var started struct {
		ListenAddr string `json:"listenAddr"`
	}
	_ = json.Unmarshal(reply["result"], &started)
	if !strings.HasPrefix(started.ListenAddr, "127.0.0.1:") {
		t.Fatalf("start result %s", reply["result"])
	}

	proxyURL, _ := url.Parse("http://" + started.ListenAddr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("GET through the proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "through the service" {
		t.Errorf("body = %q", body)
	}

	if st := rpc(t, pipe, "status", ""); !strings.Contains(string(st["result"]), `"state":"connected"`) {
		t.Errorf("status = %s", st["result"])
	}
	if r := rpc(t, pipe, "stop", ""); r["error"] != nil {
		t.Errorf("stop: %s", r["error"])
	}
	if c, err := net.DialTimeout("tcp", started.ListenAddr, 500*time.Millisecond); err == nil {
		c.Close()
		t.Errorf("%s still answers after stop", started.ListenAddr)
	}

	closed = true
	if err := app.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	// The log of the service is where its words are left.
	if data, err := os.ReadFile(filepath.Join(p.Logs, "service.log")); err != nil || !strings.Contains(string(data), "service started") {
		t.Errorf("service.log: %q, %v", data, err)
	}
	// The pipe is gone with the service.
	if c, err := DialPipe(pipe, 300*time.Millisecond); err == nil {
		c.Close()
		t.Error("the pipe still answers after Close")
	}
}

func TestStartRefusesAPipeThatIsTaken(t *testing.T) {
	pipe := uniquePipe()
	first, err := Start(Options{Paths: pathsUnder(filepath.Join(t.TempDir(), "a")), PipeName: pipe})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if second, err := Start(Options{Paths: pathsUnder(filepath.Join(t.TempDir(), "b")), PipeName: pipe}); err == nil {
		_ = second.Close()
		t.Fatal("a second service took the pipe of a running one")
	}
}

// What an installed service may be: the program must sit where an ordinary
// user cannot replace it, because the service runs it as SYSTEM.
func TestCheckInstallPath(t *testing.T) {
	t.Setenv("ProgramFiles", `C:\Program Files`)
	t.Setenv("ProgramW6432", `C:\Program Files`)
	for _, tc := range []struct {
		exe  string
		dev  bool
		ok   bool
		note string
	}{
		{`C:\Program Files\Slipstream\slipstream-service.exe`, false, true, "the normal place"},
		{`c:\program files\slipstream\slipstream-service.exe`, false, true, "case does not matter"},
		{`C:\Users\u\slipstream-service.exe`, false, false, "a folder the user writes to"},
		{`C:\Program Files Evil\slipstream-service.exe`, false, false, "a folder that only starts with the same letters"},
		{`C:\Program Files\..\Users\u\slipstream-service.exe`, false, false, "a way out of the folder"},
		{`C:\Users\u\slipstream-service.exe`, true, true, "development, said so"},
	} {
		if err := checkInstallPath(tc.exe, tc.dev); (err == nil) != tc.ok {
			t.Errorf("%s: checkInstallPath(%q, dev=%v) = %v", tc.note, tc.exe, tc.dev, err)
		}
	}
}
