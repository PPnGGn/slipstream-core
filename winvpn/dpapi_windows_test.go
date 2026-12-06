//go:build windows

package winvpn

import (
	"bytes"
	"testing"
)

// The kept session is encrypted with the account of the service. What is checked
// here is that DPAPI is wired the right way on a real Windows: the blob does not
// hold the plain text, comes back whole, and a blob that is not ours is refused.
func TestDPAPIRoundTrip(t *testing.T) {
	secret := []byte(`{"outbounds":[{"protocol":"vless","settings":{"id":"secret"}}]}`)

	blob, err := protectForAccount(secret)
	if err != nil {
		t.Fatalf("protect: %v", err)
	}
	if bytes.Contains(blob, secret) {
		t.Error("the protected blob holds the plain text")
	}
	back, err := unprotectForAccount(blob)
	if err != nil {
		t.Fatalf("unprotect: %v", err)
	}
	if !bytes.Equal(back, secret) {
		t.Errorf("unprotect returned %q", back)
	}
	if _, err := unprotectForAccount([]byte("not a DPAPI blob")); err == nil {
		t.Error("a blob that is not DPAPI was accepted")
	}
	if _, err := protectForAccount(nil); err == nil {
		t.Error("an empty plain text was protected")
	}
}
