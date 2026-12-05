package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer that the program and the test can use from
// different goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runWith runs the program with args and a stop channel that is already
// closed, so a command that would wait for Ctrl+C returns at once.
func runWith(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut syncBuffer
	stop := make(chan struct{})
	close(stop)
	code = run(args, &out, &errOut, stop)
	return code, out.String(), errOut.String()
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const freedomConfig = `{"outbounds": [{"protocol": "freedom", "tag": "proxy"}]}`

// A wrong command line is the user's mistake: say what is wrong and how to
// call, and exit with 2, as the tools of the system do.
func TestRunRejectsABadCommandLine(t *testing.T) {
	cfg := writeConfig(t, freedomConfig)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no command", nil, "usage"},
		{"unknown command", []string{"explode"}, "unknown command"},
		{"no config", []string{"run-console", "-mode", "sysproxy"}, "-config"},
		{"unknown mode", []string{"run-console", "-mode", "teleport", "-config", cfg}, "mode"},
		{"unknown flag", []string{"run-console", "-nope"}, "usage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runWith(t, tc.args...)
			if code != 2 {
				t.Errorf("exit code = %d, want 2", code)
			}
			if !strings.Contains(strings.ToLower(stderr), tc.want) {
				t.Errorf("stderr = %q, want it to mention %q", stderr, tc.want)
			}
		})
	}
}

// TUN is the next step: asked for now, it says so instead of pretending.
func TestRunTunModeIsNotThereYet(t *testing.T) {
	cfg := writeConfig(t, freedomConfig)
	code, _, stderr := runWith(t, "run-console", "-mode", "tun", "-config", cfg)
	if code != 1 || !strings.Contains(stderr, "not implemented") {
		t.Errorf("exit code %d, stderr %q; want 1 and a word that the mode is not implemented", code, stderr)
	}
}

func TestRunReportsAnUnreadableConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.json")
	code, _, stderr := runWith(t, "run-console", "-config", missing)
	if code != 1 || !strings.Contains(stderr, "nope.json") {
		t.Errorf("exit code %d, stderr %q; want 1 and the path that could not be read", code, stderr)
	}
}

func TestRunReportsAConfigThatCannotStart(t *testing.T) {
	cfg := writeConfig(t, "not json")
	code, stdout, stderr := runWith(t, "run-console", "-config", cfg)
	if code != 1 || stderr == "" {
		t.Errorf("exit code %d, stderr %q; want 1 and a reason", code, stderr)
	}
	if strings.Contains(stdout, "listening") {
		t.Errorf("stdout %q claims a listener that never started", stdout)
	}
}

// The happy way: the program prints the address, serves until it is asked to
// stop (Ctrl+C), then closes the port and exits with 0.
func TestRunSystemProxyServesUntilStopped(t *testing.T) {
	cfg := writeConfig(t, freedomConfig)
	var out, errOut syncBuffer
	stop := make(chan struct{})
	done := make(chan int, 1)
	go func() { done <- run([]string{"run-console", "-mode", "sysproxy", "-config", cfg}, &out, &errOut, stop) }()

	var addr string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && addr == "" {
		for _, line := range strings.Split(out.String(), "\n") {
			if rest, ok := strings.CutPrefix(line, "listening on "); ok {
				addr = strings.TrimSpace(rest)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if addr == "" {
		close(stop)
		t.Fatalf("the program never printed its address; stdout %q, stderr %q", out.String(), errOut.String())
	}
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Errorf("address %q is not on loopback", addr)
	}
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		close(stop)
		t.Fatalf("nothing answers on the printed address: %v", err)
	}
	c.Close()

	close(stop) // Ctrl+C
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit code = %d, want 0; stderr %q", code, errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the program did not stop")
	}
	if c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		c.Close()
		t.Errorf("%s still answers after the program stopped", addr)
	}
}
