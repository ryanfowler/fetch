package client

import (
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func listenTestUnixSocket(t *testing.T) (net.Listener, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix sockets are not supported")
	}
	// Socket paths have a small length limit, so avoid the long t.TempDir.
	dir, err := os.MkdirTemp("/tmp", "fetch-sock-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	return listener, path
}

func TestUnixSocketIgnoresProxies(t *testing.T) {
	listener, path := listenTestUnixSocket(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		w.Header().Set("X-Proxy-Authorization", r.Header.Get("Proxy-Authorization"))
		_, _ = io.WriteString(w, r.RequestURI)
	}))
	_ = server.Listener.Close()
	server.Listener = listener
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetHTTP1(true)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	defer server.Close()

	for _, raw := range []string{"http://user:secret@127.0.0.1:1", "socks5h://127.0.0.1:1", "https://127.0.0.1:1"} {
		proxy := mustURL(t, raw)
		for _, tt := range []struct {
			name      string
			explicit  *url.URL
			env       map[string]string
			version   core.HTTPVersion
			h2c       bool
			wantProto string
		}{
			{name: "configured", explicit: proxy, wantProto: "HTTP/1.1"},
			{name: "environment", env: map[string]string{"HTTP_PROXY": raw}, wantProto: "HTTP/1.1"},
			{name: "configured h2c", explicit: proxy, version: core.HTTP2, h2c: true, wantProto: "HTTP/2.0"},
			{name: "environment h2c", env: map[string]string{"HTTP_PROXY": raw}, version: core.HTTP2, h2c: true, wantProto: "HTTP/2.0"},
		} {
			t.Run(proxy.Scheme+" "+tt.name, func(t *testing.T) {
				setProxyEnvironment(t, tt.env)
				c := NewClient(ClientConfig{UnixSocket: path, Proxy: tt.explicit, HTTP: tt.version, H2C: tt.h2c})
				defer c.Close()
				target := "http://localhost/containers/json"
				if c.UsesProxy(mustURL(t, target)) {
					t.Error("UsesProxy = true, want false")
				}
				resp, err := doTestRequest(t, c, target)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != "/containers/json" || resp.Header.Get("X-Proto") != tt.wantProto {
					t.Errorf("request = %s %q, want %s with origin form", resp.Header.Get("X-Proto"), got, tt.wantProto)
				}
				if credentials := resp.Header.Get("X-Proxy-Authorization"); credentials != "" {
					t.Errorf("socket received proxy credentials %q", credentials)
				}
			})
		}
	}
}

func TestUnixSocketNeverLeavesForECH(t *testing.T) {
	setProxyEnvironment(t, nil)
	// The TCP origin is the target of the HTTPS record.
	tcpOrigin := newECHTestOrigin(t, nil)
	listener, path := listenTestUnixSocket(t)
	unixOrigin := newECHTestOrigin(t, listener)
	endpoint, queries := startServiceDNS(t, tcpOrigin.port(t), tcpOrigin.configList)

	for _, version := range []core.HTTPVersion{core.HTTPDefault, core.HTTP1, core.HTTP2} {
		for _, mode := range []core.ECHMode{core.ECHOff, core.ECHAuto, core.ECHOn} {
			before := unixOrigin.requests.Load()
			c := NewClient(ClientConfig{
				CACerts: []*x509.Certificate{unixOrigin.caCert}, ECH: mode, HTTP: version, ResolverEndpoint: endpoint, UnixSocket: path,
			})
			resp, err := doTestRequest(t, c, "https://secret.example/")
			if mode == core.ECHOn {
				if !errors.Is(err, errECHUnixSocket) {
					t.Errorf("%s with ECH on: error = %v, want %v", version, err, errECHUnixSocket)
				}
			} else if err != nil {
				t.Errorf("%s with ECH mode %d: %v", version, mode, err)
			} else if resp.TLS.ECHAccepted || unixOrigin.requests.Load() != before+1 {
				t.Errorf("%s with ECH mode %d did not use ordinary TLS on the socket", version, mode)
			}
			_ = c.Close()
		}
	}
	if got := tcpOrigin.requests.Load(); got != 0 {
		t.Errorf("TCP origin received %d requests, want 0", got)
	}
	if got := queries.Load(); got != 0 {
		t.Errorf("DNS received %d queries, want 0", got)
	}
}

func TestUnixSocketRejectsHTTP3(t *testing.T) {
	c := NewClient(ClientConfig{UnixSocket: "unused.sock", HTTP: core.HTTP3, Proxy: mustURL(t, "http://127.0.0.1:1")})
	defer c.Close()
	err := c.ValidateTransport(&http.Request{URL: mustURL(t, "https://origin.test/")})
	if err == nil || !strings.Contains(err.Error(), "HTTP/3 cannot be used with a Unix socket") {
		t.Fatalf("error = %v, want a Unix socket conflict", err)
	}
}
