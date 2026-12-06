package winvpn

import (
	"errors"
	"net"
	"testing"
	"time"
)

// The installed service asks about every connection before it serves it: only
// the person at the console may start or stop the tunnel. A refused connection
// gets an answer, so that the app can say what happened instead of "the service
// is not running".
func TestServerRefusesAConnectionTheAuthorizerTurnsAway(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil, WithAuthorizer(func(net.Conn) error {
		return errors.New("the client is not at the console")
	}))
	c := connect(t, srv)

	r := c.read() // no request was sent: the refusal comes by itself
	if r.Error == nil || r.Error.Code != CodeForbidden {
		t.Fatalf("answer = %+v, want a forbidden error", r)
	}
	if r.Error.Message != "the client is not at the console" {
		t.Errorf("message = %q", r.Error.Message)
	}
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the server kept the connection it had turned away")
	}
}

func TestServerServesAConnectionTheAuthorizerLetsIn(t *testing.T) {
	asked := 0
	srv, _, _, _ := newTestServer(t, nil, WithAuthorizer(func(net.Conn) error {
		asked++
		return nil
	}))
	c := connect(t, srv)

	var got StatusInfo
	c.wantResult(c.call("status", map[string]any{}), &got)
	if asked != 1 {
		t.Errorf("the authorizer was asked %d times, want once", asked)
	}
}

// Without an authorizer every connection is served, which is what the tests,
// the serve command and the other systems do.
func TestServerServesWithoutAnAuthorizer(t *testing.T) {
	srv, _, _, _ := newTestServer(t, nil)
	c := connect(t, srv)

	var got StatusInfo
	c.wantResult(c.call("status", map[string]any{}), &got)
}

// The URL check of the measurement is the service's, not the core's: the app
// hands the URL over with a config it also controls, and the service is the
// one with the rights.
func TestRPCMeasureDelayRefusesAURLOnThisPC(t *testing.T) {
	srv, _, engine, _ := newTestServer(t, nil)
	c := connect(t, srv)

	for _, raw := range []string{
		"http://127.0.0.1:8080/generate_204",
		"http://localhost/generate_204",
		"http://192.168.1.1/",
		"http://[::1]/",
	} {
		r := c.call("measure_delay", map[string]any{"configJson": testConfig, "url": raw})
		if r.Error == nil || r.Error.Code != CodeBadRequest {
			t.Errorf("%s: answer = %+v, want bad_request", raw, r)
		}
	}
	if engine.gotURL != "" {
		t.Errorf("the engine was asked to measure %q", engine.gotURL)
	}
}
