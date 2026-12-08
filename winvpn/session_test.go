package winvpn

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// xorCipher stands in for DPAPI: the tests are not on Windows, and what is
// checked here is the file around the encryption, not the encryption itself.
func xorCipher(b []byte) ([]byte, error) {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ 0x5a
	}
	return out, nil
}

func cipherErr([]byte) ([]byte, error) { return nil, errBoom }

func newTestStore(t *testing.T) *fileSessionStore {
	t.Helper()
	return &fileSessionStore{
		path:      filepath.Join(t.TempDir(), "session.dat"),
		protect:   xorCipher,
		unprotect: xorCipher,
	}
}

// What the service keeps is the whole request of the protected session: the
// config of the provider (password included), the mode, what the user chose.
func TestSessionStoreRoundTrip(t *testing.T) {
	s := newTestStore(t)
	want := tunParams(true)
	want.KillSwitch = boolPtr(false)
	want.IPv6, want.LanBypass, want.HijackDNS = false, true, true

	if err := s.Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, ok, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !ok {
		t.Fatal("Load found nothing after Save")
	}
	if got.ConfigJSON != want.ConfigJSON || got.Mode != want.Mode || got.IPv6 != want.IPv6 ||
		got.LanBypass != want.LanBypass || got.HijackDNS != want.HijackDNS {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got.KillSwitch == nil || *got.KillSwitch != *want.KillSwitch {
		t.Errorf("kill switch = %v, want %v", got.KillSwitch, *want.KillSwitch)
	}
}

// The file on disk must not hold the config in the clear: it carries the
// password of the provider.
func TestSessionStoreEncryptsTheConfig(t *testing.T) {
	s := newTestStore(t)
	const secret = `{"outbounds":[{"protocol":"vless","settings":{"id":"password-in-the-config"}}]}`
	if err := s.Save(StartParams{ConfigJSON: secret, Mode: ModeTun, KillSwitch: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("password-in-the-config")) {
		t.Error("the config sits in the file in the clear")
	}
	if !bytes.HasPrefix(raw, sessionMagic) {
		t.Errorf("the file does not start with the magic %q", sessionMagic)
	}
}

func TestSessionStoreWithoutAFile(t *testing.T) {
	s := newTestStore(t)
	got, ok, err := s.Load()
	if err != nil || ok || got != (StartParams{}) {
		t.Errorf("Load without a file = %+v, %v, %v; want nothing and no error", got, ok, err)
	}
}

// A file the service cannot make sense of is an error, not "no session": the
// caller must not silently treat it as a fresh start.
func TestSessionStoreRefusesWhatItCannotRead(t *testing.T) {
	tests := map[string]func(t *testing.T, s *fileSessionStore){
		"another file": func(t *testing.T, s *fileSessionStore) {
			if err := os.WriteFile(s.path, []byte("this is not ours"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"the cipher refuses": func(t *testing.T, s *fileSessionStore) {
			s.unprotect = cipherErr
			if err := s.Save(tunParams(true)); err != nil {
				t.Fatal(err)
			}
		},
		"not JSON inside": func(t *testing.T, s *fileSessionStore) {
			blob, _ := xorCipher([]byte("not JSON"))
			if err := os.WriteFile(s.path, append(append([]byte{}, sessionMagic...), blob...), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"another version": func(t *testing.T, s *fileSessionStore) {
			blob, _ := xorCipher(mustJSON(t, storedSession{Version: sessionVersion + 1, Start: tunParams(true)}))
			if err := os.WriteFile(s.path, append(append([]byte{}, sessionMagic...), blob...), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"not a tunnel": func(t *testing.T, s *fileSessionStore) {
			blob, _ := xorCipher(mustJSON(t, storedSession{Version: sessionVersion, Start: sysproxyParams()}))
			if err := os.WriteFile(s.path, append(append([]byte{}, sessionMagic...), blob...), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"no config": func(t *testing.T, s *fileSessionStore) {
			blob, _ := xorCipher(mustJSON(t, storedSession{Version: sessionVersion, Start: StartParams{Mode: ModeTun}}))
			if err := os.WriteFile(s.path, append(append([]byte{}, sessionMagic...), blob...), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, write := range tests {
		t.Run(name, func(t *testing.T) {
			s := newTestStore(t)
			write(t, s)
			if _, ok, err := s.Load(); err == nil {
				t.Errorf("Load = %v, want an error (ok=%v)", err, ok)
			}
		})
	}
}

func TestSessionStoreClear(t *testing.T) {
	s := newTestStore(t)
	if err := s.Clear(); err != nil {
		t.Errorf("Clear without a file: %v", err)
	}
	if err := s.Save(tunParams(true)); err != nil {
		t.Fatal(err)
	}
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, ok, err := s.Load(); err != nil || ok {
		t.Errorf("Load after Clear = %v, %v; want nothing", ok, err)
	}
	// Nothing of a half-written file stays behind either.
	if _, err := os.Stat(s.path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the temporary file stays behind: %v", err)
	}
}

// A failure to write must not leave the previous session file broken.
func TestSessionStoreSaveIsAtomic(t *testing.T) {
	s := newTestStore(t)
	if err := s.Save(tunParams(true)); err != nil {
		t.Fatal(err)
	}
	s.protect = cipherErr
	if err := s.Save(tunParams(false)); err == nil {
		t.Fatal("Save with a cipher that fails succeeded")
	}
	if _, ok, err := s.Load(); err != nil || !ok {
		t.Errorf("the old session is gone after a failed save: ok=%v, err=%v", ok, err)
	}
}

func TestSessionStoreRefusesOversizeFile(t *testing.T) {
	orig := maxSessionFileBytes
	maxSessionFileBytes = 64
	t.Cleanup(func() { maxSessionFileBytes = orig })

	s := newTestStore(t)
	big := append(append([]byte{}, sessionMagic...), bytes.Repeat([]byte("a"), 128)...)
	if err := os.WriteFile(s.path, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Load(); err == nil {
		t.Fatal("Load accepted a session file larger than maxSessionFileBytes")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
