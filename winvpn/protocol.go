// Package winvpn is the Windows service around the core: the controller that
// owns the session, the line protocol the app speaks to it over a named pipe,
// and (in the *_windows.go files) everything that needs the Windows API: the
// pipe itself, the service manager, the TUN adapter.
//
// The logic that does not need Windows (controller, protocol, file handling) has
// no build tag, so it is tested on every system; the platform parts sit behind
// small interfaces (Engine, Tun, GeoImporter).
package winvpn

import (
	"encoding/json"
	"errors"
)

// APIVersion is the version of the protocol, in the answer of "status". The app
// compares it with its own: after an update the app may meet an old service
// that is still running, and it must say so instead of failing in strange ways.
const APIVersion = 1

// The modes of a session.
const (
	ModeSystemProxy = "system_proxy"
	ModeTun         = "tun"
)

// The states of a session, the same names as the app's VpnStatus (Pigeon).
const (
	StateDisconnected  = "disconnected"
	StateConnecting    = "connecting"
	StateConnected     = "connected"
	StateDisconnecting = "disconnecting"
	StateError         = "error"
	StateBlocked       = "blocked"
)

// The events the service sends to a subscriber.
const (
	EventStatus     = "status"
	EventLog        = "log"
	EventTraffic    = "traffic"
	EventTunnelLost = "tunnel_lost"
)

// The codes of an error answer.
const (
	CodeBadRequest    = "bad_request"
	CodeUnknownMethod = "unknown_method"
	CodeBusy          = "busy"
	CodeNotSupported  = "not_supported"
	CodeStartFailed   = "start_failed"
	CodeStopFailed    = "stop_failed"
	CodeMeasureFailed = "measure_failed"
	CodeGeoFailed     = "geo_failed"
	CodeTooLarge      = "too_large"
	CodeForbidden     = "forbidden"
	CodeInternal      = "internal"
)

// What the controller refuses with. The server turns them into codes.
var (
	ErrBadRequest   = errors.New("bad request")
	ErrBusy         = errors.New("a session is already running")
	ErrNotSupported = errors.New("not supported")
)

// Request is one line the app sends. ID comes back unchanged in the answer, a
// number or a string as the app chose.
type Request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

// Response is the answer to one request: a result or an error.
type Response struct {
	ID     json.RawMessage `json:"id"`
	Result any             `json:"result,omitempty"`
	Error  *RPCError       `json:"error,omitempty"`
}

// RPCError is the error of an answer.
type RPCError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Event is what a subscriber receives: {"event": name, "data": ...}.
type Event struct {
	Name string `json:"event"`
	Data any    `json:"data"`
}

// StartParams is what "start" takes. The service never takes a path from the
// app: the folder of the geo bases is its own, see Paths.
type StartParams struct {
	ConfigJSON string `json:"configJson"`
	Mode       string `json:"mode"`
	// KillSwitch blocks everything that does not go through the tunnel. It is a
	// pointer so that a request that leaves the field out can be told from one
	// that asks for it off: leaving it out means on in the TUN mode (see
	// KillSwitchOn).
	KillSwitch *bool `json:"killSwitch"`
	IPv6       bool  `json:"ipv6"`
	LanBypass  bool  `json:"lanBypass"`
	// HijackDNS says that the config answers the system's DNS itself (the app
	// injected its policy: port 53 on the "socks" inbound goes to dns-out). The
	// adapter then gets a DNS address inside the tunnel for xray to catch; without
	// it a public resolver, whose queries just travel through the tunnel. The same
	// meaning as hijackDns of the Android app.
	HijackDNS bool `json:"hijackDns"`
}

// KillSwitchOn says whether the session this request asks for gets the kill
// switch. In the TUN mode it is on unless the request says otherwise: a request
// that does not carry the field (an older app, or a client that forgot it) must
// not silently lose the protection that keeps the real address from going out
// when the tunnel drops. The System Proxy mode has no tunnel to guard.
func (p StartParams) KillSwitchOn() bool {
	return p.Mode == ModeTun && (p.KillSwitch == nil || *p.KillSwitch)
}

// TunOptions are the parts of StartParams the TUN mode cares about.
type TunOptions struct {
	KillSwitch bool
	IPv6       bool
	LanBypass  bool
	HijackDNS  bool
}

// StatusInfo is the state of the session, and the data of a "status" event.
type StatusInfo struct {
	State              string `json:"state"`
	Mode               string `json:"mode,omitempty"`
	ListenAddr         string `json:"listenAddr,omitempty"`
	Error              string `json:"error,omitempty"`
	ConnectedAtEpochMs int64  `json:"connectedAtEpochMs,omitempty"`
	// KillSwitch reports whether the session (or the persistent guard holding
	// traffic while blocked/recovering) has the kill switch active.
	KillSwitch bool `json:"killSwitch,omitempty"`
}

// TrafficInfo is the data of a "traffic" event, once a second while connected.
type TrafficInfo struct {
	UplinkBytes   int64 `json:"uplinkBytes"`
	DownlinkBytes int64 `json:"downlinkBytes"`
	MemoryBytes   int64 `json:"memoryBytes"`
}

// LogInfo is the data of a "log" event.
type LogInfo struct {
	Level       string `json:"level"`
	Message     string `json:"message"`
	Source      string `json:"source"`
	TimestampMs int64  `json:"timestampMs"`
}

// TunnelLostInfo is the data of a "tunnel_lost" event.
type TunnelLostInfo struct {
	Reason string `json:"reason"`
}

// Engine is the core as the controller uses it. The real one is CoreEngine; the
// tests use a fake.
type Engine interface {
	// StartProxy starts a session with no tunnel and returns its proxy address.
	StartProxy(configJson, assetDir string) (listenAddr string, err error)
	Stop() error
	QueryTraffic() (uplink, downlink int64)
	// MemoryBytes is the memory the core holds from the system.
	MemoryBytes() int64
	MeasureDelay(configJson, assetDir, url string, timeoutMs int) (int64, error)
	XrayVersion() string
	BuildCommit() string
}

// Tun is the TUN backend: it brings the adapter, the routes and the core up
// together and takes them down again. Start returns when the traffic of the PC
// goes through the tunnel; Stop leaves no adapter and no route behind.
type Tun interface {
	Start(configJson, assetDir string, opts TunOptions) error
	// Restart brings the tunnel up again without taking the firewall down: the
	// traffic stays blocked while there is no tunnel. It is what a reconnect
	// after a lost tunnel uses, so that the moment between the old session and
	// the new one does not leak.
	Restart(configJson, assetDir string, opts TunOptions) error
	Stop() error
	// Holding says whether rules that block the traffic outside a tunnel are in
	// the system now: the session's own with the kill switch on, or the
	// persistent guard, also one a dead service left.
	Holding() bool
}
