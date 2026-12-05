package winvpn

import (
	"bytes"
	"strings"
	"testing"
)

func TestLogFanoutWritesTheFileAndTellsTheSubscribers(t *testing.T) {
	c, clock := newTestController(newFakeEngine(), nil)
	sub := c.Subscribe()
	defer sub.Close()
	var file bytes.Buffer

	logFanout{w: &file, ctl: c, now: clock.Now}.OnLog("warning", "the server did not answer", "xray")

	line := file.String()
	for _, want := range []string{"[warning]", "xray:", "the server did not answer"} {
		if !strings.Contains(line, want) {
			t.Errorf("log line %q lacks %q", line, want)
		}
	}
	if !strings.HasSuffix(line, "\n") {
		t.Errorf("log line %q does not end the line", line)
	}
	ev := takeEvents(t, sub, 1)[0]
	if ev.Name != EventLog || ev.Data.(LogInfo).Message != "the server did not answer" {
		t.Errorf("event = %+v", ev)
	}
}
