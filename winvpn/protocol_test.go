package winvpn

import (
	"encoding/json"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

// The kill switch is the one setting that keeps the real address of the PC from
// going out the moment the tunnel drops. A request that does not carry it must
// therefore mean "on" in the TUN mode: an older app, or a client that forgot
// the field, must not silently lose the protection. The System Proxy mode has
// no tunnel to guard.
func TestStartParamsKillSwitchOn(t *testing.T) {
	tests := []struct {
		name string
		p    StartParams
		want bool
	}{
		{"tun without the field", StartParams{Mode: ModeTun}, true},
		{"tun with it on", StartParams{Mode: ModeTun, KillSwitch: boolPtr(true)}, true},
		{"tun with it off", StartParams{Mode: ModeTun, KillSwitch: boolPtr(false)}, false},
		{"system proxy without the field", StartParams{Mode: ModeSystemProxy}, false},
		{"system proxy with it on", StartParams{Mode: ModeSystemProxy, KillSwitch: boolPtr(true)}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.p.KillSwitchOn(); got != tc.want {
				t.Errorf("KillSwitchOn() = %v, want %v", got, tc.want)
			}
		})
	}
}

// The same through the wire: the field is optional, and leaving it out is on.
func TestStartParamsKillSwitchFromJSON(t *testing.T) {
	tests := []struct {
		name string
		line string
		want bool
	}{
		{"omitted", `{"configJson":"{}","mode":"tun"}`, true},
		{"explicitly on", `{"configJson":"{}","mode":"tun","killSwitch":true}`, true},
		{"explicitly off", `{"configJson":"{}","mode":"tun","killSwitch":false}`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var p StartParams
			if err := json.Unmarshal([]byte(tc.line), &p); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.line, err)
			}
			if got := p.KillSwitchOn(); got != tc.want {
				t.Errorf("KillSwitchOn() = %v, want %v", got, tc.want)
			}
			if got := p.KillSwitch; (got == nil) != (tc.name == "omitted") {
				t.Errorf("the field survived as %v, want nil only when omitted", got)
			}
		})
	}
}
