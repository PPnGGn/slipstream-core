//go:build windows

package winvpn

// newTunBackend returns the TUN backend of the service (tun_windows.go). It is
// the one place that says which Tun the controller gets, so that a build without
// a tunnel is a change of one line: return nil, and a start in TUN mode is
// refused with "not supported".
func newTunBackend() Tun { return &tunBackend{} }
