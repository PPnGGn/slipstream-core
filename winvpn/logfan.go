package winvpn

import (
	"fmt"
	"io"
	"time"
)

// logFanout is the log handler of the service: every line of the core goes to
// the log file of the service and to the subscribers of the controller. The
// file is what is left to read when the app is closed or the service crashed.
type logFanout struct {
	w   io.Writer
	ctl *Controller
	now func() time.Time
}

func (l logFanout) OnLog(level, message, source string) {
	now := l.now
	if now == nil {
		now = time.Now
	}
	fmt.Fprintf(l.w, "%s [%s] %s: %s\n", now().Format("2006-01-02 15:04:05.000"), level, source, message)
	l.ctl.OnLog(level, message, source)
}
