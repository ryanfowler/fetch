package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
	"github.com/ryanfowler/fetch/internal/resolver"
)

const (
	testIDN      = "münchen.example"
	testIDNASCII = "xn--mnchen-3ya.example"
)

// Every HTTP version must use the ASCII form of an international host name
// for DNS and TLS.
func TestInternationalHostNameUsesASCII(t *testing.T) {
	certificate, _ := echTestCertificateFor(t, testIDNASCII)
	caCert, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var serverNames []string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Host)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{certificate},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			defer mu.Unlock()
			serverNames = append(serverNames, hello.ServerName)
			return nil, nil
		},
	}
	server.StartTLS()
	defer server.Close()
	port := strconv.Itoa(server.Listener.Addr().(*net.TCPAddr).Port)
	target := "https://" + testIDN + ":" + port + "/"

	dnsConfig := func(t *testing.T) ClientConfig {
		// The server ignores queries with the raw name.
		return ClientConfig{ResolverEndpoint: automaticH3DNS{silent: "m\xc3\xbcnchen\x07example"}.start(t)}
	}
	staticConfig := func(host string) func(*testing.T) ClientConfig {
		return func(*testing.T) ClientConfig {
			return ClientConfig{
				Resolve: []resolver.ResolveEntry{{Host: host, Port: port, IP: net.IPv4(127, 0, 0, 1)}},
				SystemLookupIPAddr: func(context.Context, string) ([]net.IPAddr, error) {
					return nil, errors.New("unexpected DNS lookup")
				},
			}
		}
	}
	for _, tt := range []struct {
		name   string
		config func(*testing.T) ClientConfig
	}{
		{"DNS", dnsConfig},
		{"static international name", staticConfig(testIDN)},
		{"static ASCII name", staticConfig(testIDNASCII)},
	} {
		for _, version := range []core.HTTPVersion{core.HTTPDefault, core.HTTP1, core.HTTP2} {
			t.Run(tt.name+"/"+strconv.Itoa(int(version)), func(t *testing.T) {
				setProxyEnvironment(t, nil)
				cacheDir := t.TempDir()
				for _, name := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData"} {
					t.Setenv(name, cacheDir)
				}
				mu.Lock()
				serverNames = nil
				mu.Unlock()
				cfg := tt.config(t)
				cfg.HTTP = version
				cfg.CACerts = []*x509.Certificate{caCert}
				c := NewClient(cfg)
				defer c.Close()
				resp, err := doTestRequest(t, c, target)
				mu.Lock()
				names := slices.Clone(serverNames)
				mu.Unlock()
				if err != nil {
					t.Fatalf("Do error = %v, server names = %q", err, names)
				}
				if !slices.Equal(names, []string{testIDNASCII}) {
					t.Errorf("server names = %q, want one %q", names, testIDNASCII)
				}
				if host, _ := io.ReadAll(resp.Body); string(host) != testIDNASCII+":"+port {
					t.Errorf("Host header = %q", host)
				}
				if got := resp.Request.URL.Hostname(); got != testIDN {
					t.Errorf("response request host = %q, want %q", got, testIDN)
				}
			})
		}
	}
}

func TestInternationalProxyNameUsesASCII(t *testing.T) {
	proxy := &url.URL{Scheme: "https", Host: testIDN + ":8443"}
	if got, want := canonicalProxyAddress(proxy), testIDNASCII+":8443"; got != want {
		t.Errorf("proxy address = %q, want %q", got, want)
	}
	if got := proxyTLSConfig(proxy).ServerName; got != testIDNASCII {
		t.Errorf("proxy server name = %q, want %q", got, testIDNASCII)
	}
}

func TestInternationalHostNameMatchesASCIIOrigin(t *testing.T) {
	unicode := &url.URL{Scheme: "https", Host: testIDN, Path: "/"}
	ascii := &url.URL{Scheme: "https", Host: testIDNASCII + ":443", Path: "/"}
	if !SameOrigin(unicode, ascii) || !SameOrigin(ascii, unicode) {
		t.Error("the Unicode and ASCII forms are not the same origin")
	}
	for _, u := range []*url.URL{unicode, ascii} {
		scope := cookieScopeForRequest(u)
		if !cookieScopeMatchesRequest(scope, unicode) || !cookieScopeMatchesRequest(scope, ascii) {
			t.Errorf("a cookie of %s does not match both forms of the host", u)
		}
	}
	if got, want := httpsProxyAsHTTP(unicode).Host, testIDNASCII+":443"; got != want {
		t.Errorf("proxy host = %q, want %q", got, want)
	}
}
