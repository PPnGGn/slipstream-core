package winvpn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// The service keeps the request of a protected TUN session on disk, so that a
// service that died (a crash, a power cut) can bring the tunnel back by itself
// on the next start while the persistent guard holds the traffic. Without it the
// PC would stay cut off until somebody started a session by hand.
//
// The file holds the config of the provider, password included, so it is never
// written in the clear: the platform part hands the store a pair of functions
// that encrypt and decrypt with the account of the service (DPAPI on Windows).
// The file handling itself is plain Go and is tested on every system.

// sessionVersion is the layout of the file. A version this program does not know
// is refused, not guessed at.
const sessionVersion = 1

// sessionMagic marks the file as ours, so another file that happens to be at
// the path is refused before it is handed to the cipher.
var sessionMagic = []byte("SLPSESS\x00")

// maxSessionFileBytes bounds how much of session.dat Load will read into RAM.
// Declared as a var so tests can lower it.
var maxSessionFileBytes int64 = 16 << 20

// cipherFunc is what the platform gives the store: encrypt or decrypt with the
// account of the service.
type cipherFunc func([]byte) ([]byte, error)

// SessionStore keeps one protected session across the death of the service.
type SessionStore interface {
	// Save replaces the kept session with p.
	Save(p StartParams) error
	// Load returns the kept session, if there is one.
	Load() (StartParams, bool, error)
	// Clear forgets the kept session.
	Clear() error
}

// storedSession is what the file holds before it is put into JSON: the version,
// and the request itself.
type storedSession struct {
	Version int         `json:"version"`
	Start   StartParams `json:"start"`
}

// fileSessionStore is the SessionStore of the service: one encrypted file.
type fileSessionStore struct {
	path      string
	protect   cipherFunc
	unprotect cipherFunc
}

func (s *fileSessionStore) Save(p StartParams) error {
	if s == nil {
		return nil
	}
	plain, err := json.Marshal(storedSession{Version: sessionVersion, Start: p})
	if err != nil {
		return fmt.Errorf("encode the session: %w", err)
	}
	defer clear(plain)
	blob, err := s.protect(plain)
	if err != nil {
		return fmt.Errorf("encrypt the session: %w", err)
	}
	out := make([]byte, 0, len(sessionMagic)+len(blob))
	out = append(out, sessionMagic...)
	out = append(out, blob...)

	// Write beside the file and rename over it: a crash in the middle leaves the
	// session before, not a half-written one.
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return fmt.Errorf("write the session: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("put the session in place: %w", err)
	}
	return nil
}

func (s *fileSessionStore) Load() (StartParams, bool, error) {
	if s == nil {
		return StartParams{}, false, nil
	}
	f, err := os.Open(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return StartParams{}, false, nil
	}
	if err != nil {
		return StartParams{}, false, fmt.Errorf("read the session: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSessionFileBytes+1))
	_ = f.Close()
	if err != nil {
		return StartParams{}, false, fmt.Errorf("read the session: %w", err)
	}
	if int64(len(raw)) > maxSessionFileBytes {
		return StartParams{}, false, fmt.Errorf("the session file %s exceeds %d bytes", s.path, maxSessionFileBytes)
	}
	if !bytes.HasPrefix(raw, sessionMagic) {
		return StartParams{}, false, fmt.Errorf("the session file %s is not the service's", s.path)
	}
	plain, err := s.unprotect(raw[len(sessionMagic):])
	if err != nil {
		return StartParams{}, false, fmt.Errorf("decrypt the session: %w", err)
	}
	defer clear(plain)
	var st storedSession
	if err := json.Unmarshal(plain, &st); err != nil {
		return StartParams{}, false, fmt.Errorf("decode the session: %w", err)
	}
	if st.Version != sessionVersion {
		return StartParams{}, false, fmt.Errorf("the session file is version %d, this service has %d", st.Version, sessionVersion)
	}
	if st.Start.Mode != ModeTun {
		return StartParams{}, false, fmt.Errorf("the kept session is in mode %q, not a tunnel", st.Start.Mode)
	}
	if st.Start.ConfigJSON == "" {
		return StartParams{}, false, errors.New("the kept session has no config")
	}
	return st.Start, true, nil
}

func (s *fileSessionStore) Clear() error {
	if s == nil {
		return nil
	}
	_ = os.Remove(s.path + ".tmp")
	err := os.Remove(s.path)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return fmt.Errorf("remove the session: %w", err)
}
