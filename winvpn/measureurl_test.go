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

func TestCheckMeasureConfigRefusesLocalAndPrivateProxyTargets(t *testing.T) {
	bad := map[string]string{
		"not_json":        `not json`,
		"socks_loopback":  `{"outbounds":[{"protocol":"socks","tag":"proxy","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}]}`,
		"http_metadata":   `{"outbounds":[{"protocol":"http","tag":"proxy","settings":{"servers":[{"address":"169.254.169.254","port":80}]}}]}`,
		"vless_private":   `{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"192.168.1.10","port":443}]}}]}`,
		"vless_localhost": `{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"address":"localhost","port":443}}]}`,
		"vless_lan_name":  `{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"address":"router.lan","port":443}}]}`,
		"vless_env_ref":   `{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"address":"env:SECRET_HOST","port":443}}]}`,
		"xhttp_dl_local":  `{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"address":"1.1.1.1","port":443},"streamSettings":{"network":"xhttp","xhttpSettings":{"downloadSettings":{"address":"127.0.0.1"}}}}]}`,
		"dns_metadata":    `{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"address":"1.1.1.1","port":443}}],"dns":{"servers":["https://169.254.169.254/dns-query"]}}`,
		"dns_private_obj": `{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"address":"1.1.1.1","port":443}}],"dns":{"servers":[{"address":"10.0.0.53"}]}}`,
		"wg_loopback_ep":  `{"outbounds":[{"protocol":"wireguard","tag":"proxy","settings":{"peers":[{"endpoint":"127.0.0.1:51820"}]}}]}`,
	}
	for name, cfg := range bad {
		t.Run(name, func(t *testing.T) {
			if err := checkMeasureConfig(cfg); err == nil {
				t.Errorf("%s: checkMeasureConfig accepted SSRF/local config", name)
			}
		})
	}

	good := map[string]string{
		"public_ip":     `{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"93.184.216.34","port":443}]}}]}`,
		"public_domain": `{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{"address":"vpn.example.com","port":443}}],"dns":{"servers":["1.1.1.1","https://dns.google/dns-query","fakedns"]}}`,
		"wg_public_ep":  `{"outbounds":[{"protocol":"wireguard","tag":"proxy","settings":{"peers":[{"endpoint":"93.184.216.34:51820"}]}}]}`,
		"no_address":    `{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}`,
	}
	for name, cfg := range good {
		t.Run(name, func(t *testing.T) {
			if err := checkMeasureConfig(cfg); err != nil {
				t.Errorf("%s: checkMeasureConfig rejected valid config: %v", name, err)
			}
		})
	}
}
