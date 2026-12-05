//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	slipcore "slipstream-core/core"
)

func uniquePipe() string {
	return fmt.Sprintf("SlipstreamDesktopTest-%d-%d", os.Getpid(), time.Now().UnixNano())
}

// startServe runs `serve` on a pipe of its own, as a person would in a window,
// and returns once it says it is serving. stop ends it, and the result is its
// exit code.
func startServe(t *testing.T) (pipe string, stop func() int) {
	t.Helper()
	pipe = uniquePipe()
	var out, errOut syncBuffer
	stopCh := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"serve", "-pipe", pipe, "-data", filepath.Join(t.TempDir(), "data")}, &out, &errOut, stopCh)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "serving on") {
		if time.Now().After(deadline) {
			close(stopCh)
			t.Fatalf("serve never said it was serving; stdout %q, stderr %q", out.String(), errOut.String())
		}
		select {
		case code := <-done:
			t.Fatalf("serve ended with %d; stderr %q", code, errOut.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	stopped := false
	stop = func() int {
		if stopped {
			return 0
		}
		stopped = true
		close(stopCh)
		select {
		case code := <-done:
			return code
		case <-time.After(10 * time.Second):
			t.Fatal("serve did not stop")
			return -1
		}
	}
	t.Cleanup(func() { stop() })
	return pipe, stop
}

func ctl(t *testing.T, pipe string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut syncBuffer
	stop := make(chan struct{})
	close(stop)
	code = run(append([]string{"ctl", "-pipe", pipe}, args...), &out, &errOut, stop)
	return code, out.String(), errOut.String()
}

// The way the service is tried out without installing it, and the way the app
// will talk to it: `serve` in one window, `ctl` in another, an ordinary user in
// both.
func TestServeAndCtl(t *testing.T) {
	pipe, stop := startServe(t)

	code, out, errOut := ctl(t, pipe, "status")
	if code != 0 || !strings.Contains(out, `"apiVersion":1`) || !strings.Contains(out, `"state":"disconnected"`) {
		t.Fatalf("status: code %d, stdout %q, stderr %q", code, out, errOut)
	}

	params, _ := json.Marshal(map[string]any{
		"mode":       "system_proxy",
		"configJson": `{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}`,
	})
	code, out, errOut = ctl(t, pipe, "start", string(params))
	if code != 0 || !strings.Contains(out, `"listenAddr":"127.0.0.1:`) {
		t.Fatalf("start: code %d, stdout %q, stderr %q", code, out, errOut)
	}

	// Params from a file: a config does not fit a command line comfortably.
	if code, out, _ := ctl(t, pipe, "start", "@"+writeTemp(t, string(params))); code != 1 || !strings.Contains(out, `"code":"busy"`) {
		t.Errorf("second start from a file: code %d, stdout %q; want the busy error and exit 1", code, out)
	}

	if code, out, errOut := ctl(t, pipe, "stop"); code != 0 {
		t.Errorf("stop: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	if code := stop(); code != 0 {
		t.Errorf("serve exit code = %d after being stopped", code)
	}
}

// `serve -verbose` is for finding out why a tunnel does not carry traffic: xray
// then writes who connected where, and why a connection failed, into the log of
// the service. It lasts as long as the service does.
func TestServeVerboseTurnsTheDetailedLogOnAndBackOff(t *testing.T) {
	slipcore.SetVerboseLogs(false)
	t.Cleanup(func() { slipcore.SetVerboseLogs(false) })

	var out, errOut syncBuffer
	stop := make(chan struct{})
	done := make(chan int, 1)
	pipe := uniquePipe()
	go func() {
		done <- run([]string{"serve", "-verbose", "-pipe", pipe, "-data", filepath.Join(t.TempDir(), "data")}, &out, &errOut, stop)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "serving on") {
		if time.Now().After(deadline) {
			close(stop)
			t.Fatalf("serve never started: %q %q", out.String(), errOut.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !slipcore.VerboseLogs() {
		t.Error("the detailed log is off while `serve -verbose` runs")
	}
	close(stop)
	if code := <-done; code != 0 {
		t.Errorf("exit code %d, stderr %q", code, errOut.String())
	}
	if slipcore.VerboseLogs() {
		t.Error("the detailed log stayed on after the service stopped")
	}
}

// An answer that is an error is printed all the same, and the exit code says so.
func TestCtlExitsWithOneOnAnErrorAnswer(t *testing.T) {
	pipe, _ := startServe(t)
	code, out, _ := ctl(t, pipe, "explode")
	if code != 1 || !strings.Contains(out, `"code":"unknown_method"`) {
		t.Errorf("code %d, stdout %q", code, out)
	}
}

func TestCtlSaysWhenThereIsNoService(t *testing.T) {
	var out, errOut syncBuffer
	stop := make(chan struct{})
	close(stop)
	code := run([]string{"ctl", "-pipe", uniquePipe(), "-timeout", "200ms", "status"}, &out, &errOut, stop)
	if code != 1 || !strings.Contains(errOut.String(), "service") {
		t.Errorf("code %d, stderr %q; want 1 and a word about the service", code, errOut.String())
	}
}

func TestCtlRejectsBadArguments(t *testing.T) {
	pipe := uniquePipe()
	for name, args := range map[string][]string{
		"no method":          {},
		"params not JSON":    {"status", "{not json"},
		"params file absent": {"status", "@" + filepath.Join(t.TempDir(), "nope.json")},
	} {
		if code, _, _ := ctl(t, pipe, args...); code != 2 {
			t.Errorf("%s: exit code %d, want 2", name, code)
		}
	}
}

// The program of a service that runs as SYSTEM must not be in a folder an
// ordinary user can write to.
func TestInstallRefusesAFolderTheUserCanWriteTo(t *testing.T) {
	var out, errOut syncBuffer
	code := run([]string{"install"}, &out, &errOut, nil)
	if code != 1 || !strings.Contains(errOut.String(), "Program Files") {
		t.Errorf("code %d, stderr %q; the test binary is not under Program Files", code, errOut.String())
	}
}

// The service manager starts run-service. At a console it has nothing to
// connect to, and says what to use instead.
func TestRunServiceAtAConsoleSaysUseServe(t *testing.T) {
	var out, errOut syncBuffer
	code := run([]string{"run-service"}, &out, &errOut, nil)
	if code != 2 || !strings.Contains(errOut.String(), "serve") {
		t.Errorf("code %d, stderr %q", code, errOut.String())
	}
}

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "params.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
