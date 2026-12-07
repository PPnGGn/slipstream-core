package winvpn

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeEngine stands in for the core: it records what it was asked and answers
// with what the test set.
type fakeEngine struct {
	mu         sync.Mutex
	addr       string
	startErr   error
	startCalls int
	gotConfig  string
	gotAssets  string
	stopCalls  int
	stopErr    error
	up, down   int64
	mem        int64
	delay      int64
	delayErr   error
	gotURL     string
}

func newFakeEngine() *fakeEngine { return &fakeEngine{addr: "127.0.0.1:5555"} }

func (e *fakeEngine) StartProxy(configJson, assetDir string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.startCalls++
	e.gotConfig, e.gotAssets = configJson, assetDir
	if e.startErr != nil {
		return "", e.startErr
	}
	return e.addr, nil
}

func (e *fakeEngine) Stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopCalls++
	return e.stopErr
}

func (e *fakeEngine) QueryTraffic() (int64, int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.up, e.down
}

func (e *fakeEngine) MemoryBytes() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.mem
}

func (e *fakeEngine) MeasureDelay(configJson, assetDir, url string, timeoutMs int) (int64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.gotURL = url
	return e.delay, e.delayErr
}

func (e *fakeEngine) XrayVersion() string { return "26.1.1" }
func (e *fakeEngine) BuildCommit() string { return "abc123" }

func (e *fakeEngine) calls() (start, stop int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startCalls, e.stopCalls
}

// fakeTun stands in for the Windows TUN backend.
type fakeTun struct {
	mu           sync.Mutex
	startErr     error
	startCalls   int
	stopCalls    int
	restartErr   error
	restartCalls int
	gotOpts      TunOptions
	gotConfig    string
	// holding is what Holding answers: whether blocking rules are in place.
	holding bool
}

func (t *fakeTun) Holding() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.holding
}

func (t *fakeTun) Start(configJson, assetDir string, opts TunOptions) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.startCalls++
	t.gotOpts, t.gotConfig = opts, configJson
	return t.startErr
}

func (t *fakeTun) Restart(configJson, assetDir string, opts TunOptions) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.restartCalls++
	t.gotOpts, t.gotConfig = opts, configJson
	return t.restartErr
}

func (t *fakeTun) Stop() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stopCalls++
	return nil
}

func (t *fakeTun) calls() (start, stop int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.startCalls, t.stopCalls
}

func (t *fakeTun) restarts() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.restartCalls
}

func (t *fakeTun) setRestartErr(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.restartErr = err
}

// fakeStore stands in for the encrypted file of a protected session.
type fakeStore struct {
	mu      sync.Mutex
	saved   StartParams
	has     bool
	saves   int
	clears  int
	saveErr error
	loadErr error
}

func (s *fakeStore) Save(p StartParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves++
	if s.saveErr != nil {
		return s.saveErr
	}
	s.saved, s.has = p, true
	return nil
}

func (s *fakeStore) Load() (StartParams, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return StartParams{}, false, s.loadErr
	}
	return s.saved, s.has, nil
}

func (s *fakeStore) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clears++
	s.saved, s.has = StartParams{}, false
	return nil
}

func (s *fakeStore) put(p StartParams) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saved, s.has = p, true
}

func (s *fakeStore) kept() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.has
}

// fakeClock is a clock the test moves by hand.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.UnixMilli(1_800_000_000_000)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// takeEvents reads up to n events from sub, failing the test if they do not
// come in time.
func takeEvents(t *testing.T, sub *Subscription, n int) []Event {
	t.Helper()
	var got []Event
	timeout := time.After(5 * time.Second)
	for len(got) < n {
		select {
		case ev, ok := <-sub.C:
			if !ok {
				t.Fatalf("subscription closed after %d of %d events: %v", len(got), n, got)
			}
			got = append(got, ev)
		case <-timeout:
			t.Fatalf("got %d of %d events: %v", len(got), n, got)
		}
	}
	return got
}

// waitForEvent reads from sub until an event satisfies match and returns it.
// Traffic events come every few milliseconds in these tests, so a test that
// wants a particular event must skip the others.
func waitForEvent(t *testing.T, sub *Subscription, match func(Event) bool) Event {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case ev, ok := <-sub.C:
			if !ok {
				t.Fatal("subscription closed while waiting for an event")
			}
			if match(ev) {
				return ev
			}
		case <-timeout:
			t.Fatal("the event never came")
		}
	}
}

// statesOf returns the state of every status event in evs, in order.
func statesOf(evs []Event) []string {
	var states []string
	for _, ev := range evs {
		if ev.Name == EventStatus {
			states = append(states, ev.Data.(StatusInfo).State)
		}
	}
	return states
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var errBoom = errors.New("boom")

const testConfig = `{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}`

func sysproxyParams() StartParams {
	return StartParams{ConfigJSON: testConfig, Mode: ModeSystemProxy}
}

func tunParams(killSwitch bool) StartParams {
	return StartParams{ConfigJSON: testConfig, Mode: ModeTun, KillSwitch: boolPtr(killSwitch), IPv6: true, LanBypass: true, HijackDNS: true}
}

// tunParamsDefault is a TUN request that does not carry the kill switch field,
// as an older app sends it: the service must treat it as on.
func tunParamsDefault() StartParams {
	return StartParams{ConfigJSON: testConfig, Mode: ModeTun, IPv6: true, LanBypass: true, HijackDNS: true}
}
