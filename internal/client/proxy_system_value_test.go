package client

import "testing"

// This test replaces package variables, so it must not run in parallel.
func TestWindowsSystemProxyServerValues(t *testing.T) {
	previous := runSystemCommandFunc
	t.Cleanup(func() {
		runSystemCommandFunc = previous
		systemCommandResults.Clear()
	})
	for _, test := range []struct{ server, http, https string }{
		{"127.0.0.1:8888", "http://127.0.0.1:8888", "http://127.0.0.1:8888"},
		{"http=127.0.0.1:8888", "http://127.0.0.1:8888", ""},
		{"https=127.0.0.1:8889", "", "http://127.0.0.1:8889"},
		{"http=127.0.0.1:8888;https=127.0.0.1:8889", "http://127.0.0.1:8888", "http://127.0.0.1:8889"},
		{"ftp=127.0.0.1:21;socks=127.0.0.1:1080", "", ""},
		{"socks=127.0.0.1:1080", "", ""},
		{"http=http://127.0.0.1:8888", "http://127.0.0.1:8888", ""},
		{"http=127.0.0.1:8888; https=127.0.0.1:8889", "http://127.0.0.1:8888", "http://127.0.0.1:8889"},
	} {
		systemCommandResults.Clear()
		runSystemCommandFunc = func(string, ...string) (string, bool) {
			return "    ProxyEnable    REG_DWORD    0x1\r\n    ProxyServer    REG_SZ    " + test.server + "\r\n", true
		}
		for target, want := range map[string]string{
			"http://example.com": test.http, "ws://example.com": test.http,
			"https://example.com": test.https, "wss://example.com": test.https,
		} {
			got := ""
			if proxy := windowsSystemProxy(mustURL(t, target)); proxy != nil {
				got = proxy.String()
			}
			if got != want {
				t.Errorf("ProxyServer %q for %s = %q, want %q", test.server, target, got, want)
			}
		}
	}
}
