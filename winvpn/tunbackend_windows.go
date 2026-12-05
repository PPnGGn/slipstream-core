//go:build windows

package winvpn

// newTunBackend returns the TUN backend of the service, or nil where there is
// none: a start in TUN mode is then refused with "not supported".
func newTunBackend() Tun { return nil }
