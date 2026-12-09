package winvpn

import "testing"

// The service makes the measurement with its own rights, SYSTEM among them, and
// the URL comes from the app. It must lead to the internet and nowhere else: a
// request to a service of this PC, or of its network, is the app pointing the
// service at something it could not reach itself.
func TestMeasureURLLeadsToTheInternet(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/generate_204",
		"https://www.gstatic.com/generate_204",
		"https://example.com./",
		"http://8.8.8.8/",
		"http://[2001:4860:4860::8888]/",
		"https://xn--80ak6aa92e.com/",
	} {
		if err := checkMeasureURL(raw); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestMeasureURLRefusesThisPCAndItsNetwork(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:8080/",
		"http://localhost/",
		"http://notebook.localhost:8080/",
		"http://[::1]/",
		"http://[::ffff:127.0.0.1]/",
		"http://0.0.0.0/",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.1.2.3/",
		"http://172.16.0.1/",
		"http://192.168.1.1/",
		"http://[fd00::1]/",
		"http://100.64.0.1/",
		"http://198.18.0.1/",
		"http://2130706433/",
		"http://127.1/",
		"http://0x7f000001/",
		"http://router/",
		"http://router.lan/",
		"http://printer.local/",
		"http://wpad.corp/",
		"http://intranet/",
	} {
		if err := checkMeasureURL(raw); err == nil {
			t.Errorf("%s: let through", raw)
		}
	}
}

func TestMeasureURLRefusesWhatIsNotAWebRequest(t *testing.T) {
	for _, raw := range []string{
		"",
		"ftp://example.com/",
		"file:///C:/Windows/win.ini",
		"//example.com/",
		"http:///generate_204",
		"http://user:pass@example.com/",
		"http://example.com:notaport/",
	} {
		if err := checkMeasureURL(raw); err == nil {
			t.Errorf("%s: let through", raw)
		}
	}
}
