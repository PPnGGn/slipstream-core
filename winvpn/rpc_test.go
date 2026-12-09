package winvpn

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rpcClient is the app's side of a connection, as the tests play it.
type rpcClient struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
	done chan struct{} // closed when the server has finished with the connection
	next int
}

type rpcReply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *RPCError       `json:"error"`
	Event  string          `json:"event"`
	Data   json.RawMessage `json:"data"`
}

func connect(t *testing.T, srv *Server) *rpcClient {
	t.Helper()
	a, b := net.Pipe()
	c := &rpcClient{t: t, conn: a, r: bufio.NewReader(a), done: make(chan struct{})}
	go func() { srv.ServeConn(b); close(c.done) }()
	t.Cleanup(func() { _ = a.Close() })
	return c
}

func (c *rpcClient) sendRaw(line string) {
	c.t.Helper()
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.conn.Write([]byte(line + "\n")); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

func (c *rpcClient) read() rpcReply {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	var reply rpcReply
	if err := json.Unmarshal(line, &reply); err != nil {
		c.t.Fatalf("reply %q is not JSON: %v", line, err)
	}
	return reply
}

func (c *rpcClient) call(method string, params any) rpcReply {
	c.t.Helper()
	c.next++
	raw, err := json.Marshal(map[string]any{"id": c.next, "method": method, "params": params})
	if err != nil {
		c.t.Fatal(err)
	}
	c.sendRaw(string(raw))
	reply := c.read()
	if want := fmt.Sprint(c.next); string(reply.ID) != want {
		c.t.Fatalf("reply id %s, want %s", reply.ID, want)
	}
	return reply
}

func (c *rpcClient) wantResult(r rpcReply, into any) {
	c.t.Helper()
	if r.Error != nil {
		c.t.Fatalf("error reply: %+v", r.Error)
	}
	if into != nil {
		if err := json.Unmarshal(r.Result, into); err != nil {
			c.t.Fatalf("result %s: %v", r.Result, err)
		}
	}
}

type fakeImporter struct {
	gotDir string
	names  []string
	err    error
}

func (f *fakeImporter) Import(_ net.Conn, dir string) ([]string, error) {
	f.gotDir = dir
	return f.names, f.err
}

func newTestServer(t *testing.T, imp GeoImporter, opts ...ServerOption) (*Server, *Controller, *fakeEngine, *fakeTun) {
	t.Helper()
	engine, tun := newFakeEngine(), &fakeTun{}
	ctl, _ := newTestController(engine, tun)
	t.Cleanup(func() { _ = ctl.Close() })
	return NewServer(ctl, imp, opts...), ctl, engine, tun
}

func TestRPCStatus(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil)
	c := connect(t, srv)
	var got struct {
		APIVersion  int    `json:"apiVersion"`
		State       string `json:"state"`
		XrayVersion string `json:"xrayVersion"`
		Commit      string `json:"commit"`
	}
	c.wantResult(c.call("status", map[string]any{}), &got)
	if got.APIVersion != APIVersion || got.State != StateDisconnected || got.XrayVersion != "26.1.1" || got.Commit != "abc123" {
		t.Errorf("status = %+v", got)
	}
}

func TestRPCStartStatusStop(t *testing.T) {
	srv, _, engine, _ := newTestServer(t, nil)
	c := connect(t, srv)

	var started struct {
		ListenAddr string `json:"listenAddr"`
	}
	c.wantResult(c.call("start", StartParams{ConfigJSON: testConfig, Mode: ModeSystemProxy}), &started)
	if started.ListenAddr != "127.0.0.1:5555" {
		t.Errorf("start result = %+v", started)
	}
	if got, _ := engine.calls(); got != 1 {
		t.Errorf("the core was started %d times", got)
	}

	var st struct {
		State      string `json:"state"`
		Mode       string `json:"mode"`
		ListenAddr string `json:"listenAddr"`
	}
	c.wantResult(c.call("status", nil), &st)
	if st.State != StateConnected || st.Mode != ModeSystemProxy || st.ListenAddr != "127.0.0.1:5555" {
		t.Errorf("status = %+v", st)
	}

	c.wantResult(c.call("stop", nil), nil)
	c.wantResult(c.call("status", nil), &st)
	if st.State != StateDisconnected {
		t.Errorf("state after stop = %q", st.State)
	}
}

func TestRPCErrorsCarryACode(t *testing.T) {
	srv, _, engine, _ := newTestServer(t, nil)
	c := connect(t, srv)

	for _, tc := range []struct {
		name   string
		method string
		params any
		code   string
	}{
		{"unknown method", "explode", nil, CodeUnknownMethod},
		{"start with a bad mode", "start", StartParams{ConfigJSON: testConfig, Mode: "teleport"}, CodeBadRequest},
		{"start with params of the wrong shape", "start", "a string", CodeBadRequest},
		{"geo import with no importer", "import_geo", map[string]string{"dir": `C:\x`}, CodeNotSupported},
	} {
		if r := c.call(tc.method, tc.params); r.Error == nil || r.Error.Code != tc.code {
			t.Errorf("%s: reply %+v, want error code %q", tc.name, r.Error, tc.code)
		}
	}

	// A start that the core refuses says why, with its own code.
	engine.mu.Lock()
	engine.startErr = errBoom
	engine.mu.Unlock()
	if r := c.call("start", sysproxyParams()); r.Error == nil || r.Error.Code != CodeStartFailed || !strings.Contains(r.Error.Message, "boom") {
		t.Errorf("failed start: %+v", r.Error)
	}
	engine.mu.Lock()
	engine.startErr = nil
	engine.mu.Unlock()

	c.wantResult(c.call("start", sysproxyParams()), nil)
	if r := c.call("start", sysproxyParams()); r.Error == nil || r.Error.Code != CodeBusy {
		t.Errorf("second start: %+v, want busy", r.Error)
	}
}

// One bad line does not end the conversation.
func TestRPCMalformedLineGetsAnErrorAndTheConnectionStaysOpen(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil)
	c := connect(t, srv)
	c.sendRaw("this is not json")
	if r := c.read(); r.Error == nil || r.Error.Code != CodeBadRequest {
		t.Errorf("reply to garbage = %+v", r)
	}
	c.sendRaw(`{"id":7,"method":"status"}`) // no params at all is fine
	if r := c.read(); r.Error != nil || string(r.ID) != "7" {
		t.Errorf("reply after garbage = %+v", r)
	}
	c.sendRaw("") // empty lines are skipped
	c.sendRaw(`{"id":"abc","method":"status"}`)
	if r := c.read(); r.Error != nil || string(r.ID) != `"abc"` {
		t.Errorf("the id came back as %s, want the string as sent", r.ID)
	}
}

func TestRPCMeasureDelayAndQueries(t *testing.T) {
	srv, _, engine, _ := newTestServer(t, nil)
	engine.up, engine.down, engine.mem, engine.delay = 11, 22, 33, 84
	c := connect(t, srv)

	var tr TrafficInfo
	c.wantResult(c.call("query_traffic", nil), &tr)
	if tr.UplinkBytes != 11 || tr.DownlinkBytes != 22 {
		t.Errorf("traffic = %+v", tr)
	}
	var mem struct {
		RetainedBytes int64 `json:"retainedBytes"`
	}
	c.wantResult(c.call("query_memory", nil), &mem)
	if mem.RetainedBytes != 33 {
		t.Errorf("memory = %+v", mem)
	}

	var d struct {
		DelayMs int64 `json:"delayMs"`
	}
	c.wantResult(c.call("measure_delay", map[string]any{"configJson": testConfig, "url": "https://example.test/204", "timeoutMs": 3000}), &d)
	if d.DelayMs != 84 || engine.gotURL != "https://example.test/204" {
		t.Errorf("delay = %+v, url %q", d, engine.gotURL)
	}

	engine.mu.Lock()
	engine.delayErr = errors.New("timeout")
	engine.mu.Unlock()
	if r := c.call("measure_delay", map[string]any{"configJson": testConfig, "url": "https://example.test/204", "timeoutMs": 3000}); r.Error == nil || r.Error.Code != CodeMeasureFailed {
		t.Errorf("failed measure: %+v", r.Error)
	}
	if r := c.call("measure_delay", map[string]any{"configJson": "", "url": ""}); r.Error == nil || r.Error.Code != CodeBadRequest {
		t.Errorf("measure with nothing to measure: %+v", r.Error)
	}
}

func TestRPCImportGeo(t *testing.T) {
	imp := &fakeImporter{names: []string{"geosite.dat", "geoip.dat"}}
	srv, _, _, _ := newTestServer(t, imp)
	c := connect(t, srv)

	var got struct {
		Files []string `json:"files"`
	}
	c.wantResult(c.call("import_geo", map[string]string{"dir": `C:\Users\u\geo`}), &got)
	if imp.gotDir != `C:\Users\u\geo` || len(got.Files) != 2 {
		t.Errorf("importer got %q, result %+v", imp.gotDir, got)
	}
	if r := c.call("import_geo", map[string]string{}); r.Error == nil || r.Error.Code != CodeBadRequest {
		t.Errorf("import with no dir: %+v", r.Error)
	}
	imp.err = errBoom
	if r := c.call("import_geo", map[string]string{"dir": `C:\x`}); r.Error == nil || r.Error.Code != CodeGeoFailed {
		t.Errorf("failed import: %+v", r.Error)
	}
}

// subscribe turns the connection into a stream of events: first the current
// status, then whatever happens.
func TestRPCSubscribeStreamsEvents(t *testing.T) {
	srv, ctl, _, _ := newTestServer(t, nil)
	c := connect(t, srv)

	c.wantResult(c.call("subscribe", nil), nil)
	first := c.read()
	if first.Event != EventStatus {
		t.Fatalf("first event = %+v, want the current status", first)
	}
	var st StatusInfo
	if err := json.Unmarshal(first.Data, &st); err != nil || st.State != StateDisconnected {
		t.Errorf("first status = %s (%v)", first.Data, err)
	}

	if _, err := ctl.Start(sysproxyParams()); err != nil {
		t.Fatal(err)
	}
	var seen []string
	for len(seen) < 2 {
		ev := c.read()
		if ev.Event != EventStatus {
			continue
		}
		var s StatusInfo
		_ = json.Unmarshal(ev.Data, &s)
		seen = append(seen, s.State)
	}
	if !sameStrings(seen, []string{StateConnecting, StateConnected}) {
		t.Errorf("states = %v", seen)
	}

	ctl.OnLog("warning", "hello", "xray")
	for {
		ev := c.read()
		if ev.Event == EventLog {
			var l LogInfo
			_ = json.Unmarshal(ev.Data, &l)
			if l.Message != "hello" || l.Level != "warning" || l.Source != "xray" {
				t.Errorf("log = %+v", l)
			}
			break
		}
	}

	_ = c.conn.Close() // the app goes away: the server notices and lets go
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not finish with a closed subscriber")
	}
}

func TestRPCLineThatIsTooLongEndsTheConnection(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil, WithMaxLine(64))
	c := connect(t, srv)
	long := `{"id":1,"method":"status","params":{"pad":"` + strings.Repeat("x", 200) + `"}}` + "\n"
	// The server stops reading at the limit and closes, so this write may fail.
	go func() { _, _ = c.conn.Write([]byte(long)) }()
	if r := c.read(); r.Error == nil || r.Error.Code != CodeTooLarge {
		t.Errorf("reply = %+v, want too_large", r.Error)
	}
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not closed")
	}
}

func TestRPCIdleConnectionIsClosed(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil, WithIdleTimeout(50*time.Millisecond))
	c := connect(t, srv)
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("an idle connection was kept open")
	}
}

// A subscriber is not idle: it is meant to wait.
func TestRPCSubscriberIsNotClosedForBeingIdle(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil, WithIdleTimeout(50*time.Millisecond))
	c := connect(t, srv)
	c.wantResult(c.call("subscribe", nil), nil)
	_ = c.read()
	select {
	case <-c.done:
		t.Fatal("a subscriber was closed as idle")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestServeAcceptsConnectionsUntilTheListenerCloses(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()

	for range 2 { // two clients one after the other
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write([]byte(`{"id":1,"method":"status"}` + "\n"))
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil || !strings.Contains(string(line), `"result"`) {
			t.Errorf("reply %q, %v", line, err)
		}
		conn.Close()
	}

	_ = l.Close()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the listener closed")
	}
}

func TestRPCConnLimit(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil, WithMaxConns(2))
	c1 := connect(t, srv)
	c2 := connect(t, srv)
	// Confirm both connections are active before opening a third.
	c1.wantResult(c1.call("status", nil), nil)
	c2.wantResult(c2.call("status", nil), nil)

	c3 := connect(t, srv)
	r := c3.read()
	if r.Error == nil || r.Error.Code != CodeBusy {
		t.Fatalf("3rd connection reply = %+v, want busy error", r)
	}
	select {
	case <-c3.done:
	case <-time.After(5 * time.Second):
		t.Fatal("excess connection was not closed")
	}
}

func TestRPCSubscriberLimit(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil, WithMaxSubscribers(1))
	c1 := connect(t, srv)
	c1.wantResult(c1.call("subscribe", nil), nil)
	_ = c1.read() // initial status event

	c2 := connect(t, srv)
	r := c2.call("subscribe", nil)
	if r.Error == nil || r.Error.Code != CodeBusy {
		t.Fatalf("2nd subscriber reply = %+v, want busy error", r)
	}
}

// Fast User Switching can change the active console user while a pipe
// connection stays open. Mutating commands must re-run the authorizer.
func TestRPCReauthorizesMutatingMethods(t *testing.T) {
	var allow atomic.Bool
	allow.Store(true)
	var calls atomic.Int32
	srv, _, _, _ := newTestServer(t, nil, WithAuthorizer(func(net.Conn) error {
		calls.Add(1)
		if !allow.Load() {
			return errors.New("console user changed")
		}
		return nil
	}))
	c := connect(t, srv)
	c.wantResult(c.call("status", nil), nil)
	if calls.Load() != 1 {
		t.Fatalf("authorizer calls after connect+status = %d, want 1", calls.Load())
	}

	// Console user switched away: mutating methods must now be refused.
	allow.Store(false)
	for _, tc := range []struct {
		method string
		params any
	}{
		{"start", sysproxyParams()},
		{"stop", nil},
		{"measure_delay", map[string]any{"configJson": testConfig, "url": "https://example.test/204"}},
		{"import_geo", map[string]string{"dir": `C:\geo`}},
	} {
		r := c.call(tc.method, tc.params)
		if r.Error == nil || r.Error.Code != CodeForbidden {
			t.Errorf("%s after auth revocation = %+v, want forbidden", tc.method, r.Error)
		}
	}
}

type panickingImporter struct{}

func (panickingImporter) Import(net.Conn, string) ([]string, error) {
	panic("secret internal token 9999")
}

func TestRPCPanicDoesNotLeakInternalDetails(t *testing.T) {
	srv, _, _, _ := newTestServer(t, panickingImporter{})
	c := connect(t, srv)
	r := c.call("import_geo", map[string]string{"dir": `C:\geo`})
	if r.Error == nil || r.Error.Code != CodeInternal {
		t.Fatalf("reply = %+v, want internal error", r)
	}
	if strings.Contains(r.Error.Message, "secret internal token") {
		t.Errorf("panic error leaked raw details: %q", r.Error.Message)
	}
}

// A proxy server on the LAN or behind Tailscale is a real setup: start takes
// such a config, and the delay of that server must be measurable too.
func TestRPCMeasureDelayAcceptsAProxyOnThePrivateNetwork(t *testing.T) {
	for name, addr := range map[string]string{"lan": "192.168.1.10", "tailscale": "100.101.102.103"} {
		t.Run(name, func(t *testing.T) {
			srv, _, engine, _ := newTestServer(t, nil)
			c := connect(t, srv)
			cfg := `{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"` + addr + `","port":443}]}}]}`
			r := c.call("measure_delay", map[string]any{"configJson": cfg, "url": "https://example.test/204"})
			if r.Error != nil {
				t.Fatalf("reply = %+v, want a result", r)
			}
			if engine.gotURL != "https://example.test/204" {
				t.Errorf("engine got url %q, want the probe url", engine.gotURL)
			}
		})
	}
}

func TestRPCServerCloseDropsActiveConnections(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil)
	c := connect(t, srv)
	c.wantResult(c.call("subscribe", nil), nil)
	_ = c.read() // initial status

	srv.Close()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Server.Close did not terminate active subscriber connection")
	}
}
