package core

import (
	"strings"
	"testing"
)

func TestParseProxyURL(t *testing.T) {
	for value, want := range map[string]string{
		"proxy.example.com:8080":      "http://proxy.example.com:8080",
		"localhost:3128":              "http://localhost:3128",
		"[2001:db8::1]:3128":          "http://[2001:db8::1]:3128",
		"user:pass@proxy.example":     "http://user:pass@proxy.example",
		"http://proxy.example:8080":   "http://proxy.example:8080",
		"socks5h://user:pass@[::1]:1": "socks5h://user:pass@[::1]:1",
	} {
		got, err := ParseProxyURL(value)
		if err != nil || got.String() != want {
			t.Errorf("ParseProxyURL(%q) = %v, %v; want %q", value, got, err, want)
		}
	}
	for _, value := range []string{"://proxy", "proxy.example:port"} {
		if got, err := ParseProxyURL(value); err == nil {
			t.Errorf("ParseProxyURL(%q) = %v, want an error", value, got)
		}
	}
}

func TestProxyValueErrorHidesCredentials(t *testing.T) {
	for _, value := range []string{
		"secret@proxy.example:port",
		"secret:secret@proxy.example:port",
		"secret:se@cret@proxy.example:port",
		"http://secret:secret@proxy.example:port",
		"http:/secret:secret@proxy.example",
	} {
		got := NewValueError("proxy", value, "", false).Error()
		if strings.Contains(got, "secret") || strings.Contains(got, "cret@") || !strings.Contains(got, "proxy.example") {
			t.Errorf("error for %q = %q", value, got)
		}
	}
}
