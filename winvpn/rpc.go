package winvpn

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// GeoImporter takes the geo bases of the app into the service's own folder. The
// real one (Windows) reads them with the rights of the client that asked, see
// importer_windows.go.
type GeoImporter interface {
	Import(conn net.Conn, dir string) (files []string, err error)
}

const (
	defaultMaxLine        = 16 << 20 // a config with a large rule set is a few MB
	defaultIdleTimeout    = 30 * time.Second
	defaultMaxConns       = 32
	defaultMaxSubscribers = 16
	writeTimeout          = 10 * time.Second
	minMeasureMs          = 1
	maxMeasureMs          = 30_000
	defaultMeasureMs      = 5_000
)

// Server speaks the protocol of the app: one JSON object per line, a request
// from the app and an answer from the service, until the app asks to
// "subscribe", after which the connection carries events to the app.
//
// Every connection is its own goroutine, and the requests of one connection are
// answered in order. A connection that says nothing for the idle time is closed;
// the app opens one connection per request, which is cheap on a pipe.
type Server struct {
	ctl       *Controller
	geo       GeoImporter
	maxLine   int
	idle      time.Duration
	maxConns  int
	maxSubs   int
	authorize func(net.Conn) error

	mu         sync.Mutex
	closed     bool
	conns      map[net.Conn]struct{}
	activeSubs int
	wg         sync.WaitGroup
}

// ServerOption changes a Server; the tests use them to make limits small.
type ServerOption func(*Server)

// WithMaxLine sets the longest request line, in bytes.
func WithMaxLine(n int) ServerOption { return func(s *Server) { s.maxLine = n } }

// WithIdleTimeout sets how long a connection may stay silent before it is closed.
func WithIdleTimeout(d time.Duration) ServerOption { return func(s *Server) { s.idle = d } }

// WithMaxConns limits simultaneous RPC connections.
func WithMaxConns(n int) ServerOption { return func(s *Server) { s.maxConns = n } }

// WithMaxSubscribers limits simultaneous event subscribers.
func WithMaxSubscribers(n int) ServerOption { return func(s *Server) { s.maxSubs = n } }

// WithAuthorizer makes every connection pass fn before it is served, and a
// connection fn refuses is closed with a "forbidden" answer (see ServeConn).
// The installed service uses it to keep everyone but the person at the console
// from the tunnel, see consoleUserOnly.
func WithAuthorizer(fn func(net.Conn) error) ServerOption {
	return func(s *Server) { s.authorize = fn }
}

// NewServer makes a server for ctl. geo may be nil where geo import is not
// available; the method then answers "not_supported".
func NewServer(ctl *Controller, geo GeoImporter, opts ...ServerOption) *Server {
	s := &Server{
		ctl:      ctl,
		geo:      geo,
		maxLine:  defaultMaxLine,
		idle:     defaultIdleTimeout,
		maxConns: defaultMaxConns,
		maxSubs:  defaultMaxSubscribers,
		conns:    map[net.Conn]struct{}{},
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Close stops accepting new connections, closes every active connection
// (including subscribers), and waits for ServeConn goroutines to finish.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.mu.Unlock()
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
}

func (s *Server) trackConn(conn net.Conn) (ok bool, tooMany bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, false
	}
	if s.maxConns > 0 && len(s.conns) >= s.maxConns {
		return false, true
	}
	s.conns[conn] = struct{}{}
	s.wg.Add(1)
	return true, false
}

func (s *Server) untrackConn(conn net.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
	s.wg.Done()
}

// Serve accepts connections from l until it is closed, each served in a
// goroutine of its own. It returns nil when l was closed and the error of
// Accept otherwise.
func (s *Server) Serve(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.ServeConn(conn)
	}
}

// ServeConn serves one connection until it ends, and closes it. A connection
// the authorizer turns away gets one error line and nothing else.
func (s *Server) ServeConn(conn net.Conn) {
	defer conn.Close()

	ok, tooMany := s.trackConn(conn)
	if !ok {
		if tooMany {
			s.write(conn, Response{Error: &RPCError{Code: CodeBusy, Message: "too many concurrent connections"}})
		}
		return
	}
	defer s.untrackConn(conn)

	if s.authorize != nil {
		if err := s.authorize(conn); err != nil {
			// The answer is a line like any other, so that the app can say why
			// instead of "the service is not running".
			s.write(conn, Response{Error: &RPCError{Code: CodeForbidden, Message: err.Error()}})
			return
		}
	}

	scanner := bufio.NewScanner(conn)
	initial := min(4096, s.maxLine)
	scanner.Buffer(make([]byte, 0, initial), s.maxLine)

	for {
		if s.idle > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(s.idle))
		}
		if !scanner.Scan() {
			if errors.Is(scanner.Err(), bufio.ErrTooLong) {
				s.write(conn, Response{Error: &RPCError{Code: CodeTooLarge, Message: fmt.Sprintf("a request is longer than %d bytes", s.maxLine)}})
			}
			return
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			if !s.write(conn, Response{Error: &RPCError{Code: CodeBadRequest, Message: "the line is not a JSON request"}}) {
				return
			}
			continue
		}
		if req.Method == "subscribe" {
			s.subscribe(conn, req)
			return
		}
		if !s.write(conn, s.dispatch(conn, req)) {
			return
		}
	}
}

// write sends one JSON value and a newline. It reports whether the app got it:
// on false the connection is done with.
func (s *Server) write(conn net.Conn, v any) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		raw, _ = json.Marshal(Response{Error: &RPCError{Code: CodeInternal, Message: "the answer cannot be encoded"}})
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err = conn.Write(append(raw, '\n'))
	return err == nil
}

// subscribe answers the request and then streams events until the app hangs up
// or falls behind.
func (s *Server) subscribe(conn net.Conn, req Request) {
	s.mu.Lock()
	if s.maxSubs > 0 && s.activeSubs >= s.maxSubs {
		s.mu.Unlock()
		s.write(conn, fail(req.ID, CodeBusy, errors.New("too many active subscribers")))
		return
	}
	s.activeSubs++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.activeSubs--
		s.mu.Unlock()
	}()

	_ = conn.SetReadDeadline(time.Time{}) // a subscriber is meant to wait
	sub := s.ctl.Subscribe()
	defer sub.Close()

	if !s.write(conn, Response{ID: req.ID, Result: map[string]any{"subscribed": true}}) {
		return
	}
	// The state now, so the app need not ask: what happened since Subscribe is
	// queued behind it and ends in the same state.
	if !s.write(conn, Event{Name: EventStatus, Data: s.ctl.Status()}) {
		return
	}

	gone := make(chan struct{})
	go func() { // the app sends nothing now; the read ends when it closes
		_, _ = io.Copy(io.Discard, conn)
		close(gone)
	}()
	for {
		select {
		case ev, ok := <-sub.C:
			if !ok || !s.write(conn, ev) {
				return
			}
		case <-gone:
			return
		}
	}
}

func fail(id json.RawMessage, code string, err error) Response {
	return Response{ID: id, Error: &RPCError{Code: code, Message: err.Error()}}
}

func isMutatingMethod(method string) bool {
	switch method {
	case "start", "stop", "import_geo", "measure_delay":
		return true
	}
	return false
}

// dispatch runs one request. A panic in a handler is an answer, not the end of
// the service.
func (s *Server) dispatch(conn net.Conn, req Request) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			// Do not expose raw panic values (which may contain config or
			// internal paths) to RPC callers.
			resp = fail(req.ID, CodeInternal, errors.New("internal error"))
		}
	}()

	// Re-verify authorization on mutating commands so a long-lived connection
	// cannot keep controlling the service after Fast User Switching changes
	// the active console session.
	if s.authorize != nil && isMutatingMethod(req.Method) {
		if err := s.authorize(conn); err != nil {
			return fail(req.ID, CodeForbidden, err)
		}
	}

	ok := func(result any) Response { return Response{ID: req.ID, Result: result} }

	switch req.Method {
	case "status":
		xray, commit := s.ctl.Versions()
		return ok(struct {
			APIVersion int `json:"apiVersion"`
			StatusInfo
			XrayVersion string `json:"xrayVersion"`
			Commit      string `json:"commit"`
		}{APIVersion, s.ctl.Status(), xray, commit})

	case "start":
		var p StartParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return fail(req.ID, CodeBadRequest, fmt.Errorf("start: the params are not a start request: %w", err))
		}
		addr, err := s.ctl.Start(p)
		switch {
		case errors.Is(err, ErrBadRequest):
			return fail(req.ID, CodeBadRequest, err)
		case errors.Is(err, ErrBusy):
			return fail(req.ID, CodeBusy, err)
		case errors.Is(err, ErrNotSupported):
			return fail(req.ID, CodeNotSupported, err)
		case err != nil:
			return fail(req.ID, CodeStartFailed, err)
		}
		return ok(map[string]any{"listenAddr": addr})

	case "stop":
		if err := s.ctl.Stop(); err != nil {
			return fail(req.ID, CodeStopFailed, err)
		}
		return ok(struct{}{})

	case "query_traffic":
		return ok(s.ctl.Traffic())

	case "query_memory":
		return ok(map[string]any{"retainedBytes": s.ctl.MemoryBytes()})

	case "measure_delay":
		return s.measureDelay(req)

	case "import_geo":
		return s.importGeo(conn, req)
	}
	return fail(req.ID, CodeUnknownMethod, fmt.Errorf("unknown method %q", req.Method))
}

func (s *Server) measureDelay(req Request) Response {
	var p struct {
		ConfigJSON string `json:"configJson"`
		URL        string `json:"url"`
		TimeoutMs  int    `json:"timeoutMs"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil || p.ConfigJSON == "" || p.URL == "" {
		return fail(req.ID, CodeBadRequest, errors.New("measure_delay: configJson and url are required"))
	}
	// The service makes this request with its own rights, so the URL must lead
	// to the internet: checkMeasureURL refuses the PC itself, its network and
	// anything that is not a plain web request.
	if err := checkMeasureURL(p.URL); err != nil {
		return fail(req.ID, CodeBadRequest, fmt.Errorf("measure_delay: %w", err))
	}
	// The proxy server in the config is not checked the same way: a server on
	// the LAN or behind Tailscale is a real setup, start accepts it just the
	// same, and env: addresses are refused by the core's hardening of the config.
	if p.TimeoutMs == 0 {
		p.TimeoutMs = defaultMeasureMs
	}
	p.TimeoutMs = max(minMeasureMs, min(maxMeasureMs, p.TimeoutMs))

	delay, err := s.ctl.MeasureDelay(p.ConfigJSON, p.URL, p.TimeoutMs)
	if err != nil {
		return fail(req.ID, CodeMeasureFailed, err)
	}
	return Response{ID: req.ID, Result: map[string]any{"delayMs": delay}}
}

func (s *Server) importGeo(conn net.Conn, req Request) Response {
	if s.geo == nil {
		return fail(req.ID, CodeNotSupported, errors.New("import_geo: not available in this service"))
	}
	var p struct {
		Dir string `json:"dir"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil || p.Dir == "" {
		return fail(req.ID, CodeBadRequest, errors.New("import_geo: dir is required"))
	}
	files, err := s.geo.Import(conn, p.Dir)
	if err != nil {
		return fail(req.ID, CodeGeoFailed, err)
	}
	return Response{ID: req.ID, Result: map[string]any{"files": files}}
}
