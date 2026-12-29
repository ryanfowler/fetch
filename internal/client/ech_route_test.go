package client

import (
	"context"
	"crypto/ecdh"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryanfowler/fetch/internal/core"
	"github.com/ryanfowler/fetch/internal/resolver"
)

const (
	testDNSTypeA     = 1
	testDNSTypeHTTPS = 65
)

// echTestOrigin is a TLS server for secret.example that accepts ECH.
type echTestOrigin struct {
	*httptest.Server
	caCert     *x509.Certificate
	configList []byte
	requests   atomic.Int32
}

func newECHTestOrigin(t *testing.T, listener net.Listener) *echTestOrigin {
	t.Helper()
	certificate, _ := echTestCertificate(t)
	caCert, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := testECHConfig(7, key.PublicKey().Bytes(), "public.example")
	origin := &echTestOrigin{caCert: caCert, configList: testECHConfigList(config)}
	origin.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		origin.requests.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	if listener != nil {
		_ = origin.Listener.Close()
		origin.Listener = listener
	}
	origin.Config.ErrorLog = log.New(io.Discard, "", 0)
	origin.TLS = &tls.Config{
		Certificates:             []tls.Certificate{certificate},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{Config: config, PrivateKey: key.Bytes()}},
	}
	origin.EnableHTTP2 = true
	origin.StartTLS()
	t.Cleanup(origin.Close)
	return origin
}

func (o *echTestOrigin) port(t *testing.T) int {
	t.Helper()
	return o.Listener.Addr().(*net.TCPAddr).Port
}

// startServiceDNS answers A queries with 127.0.0.1, and HTTPS queries with a
// record that has configList and the encoded service parameters in params,
// whose keys must be less than 3. A nil configList means that no HTTPS record
// exists. The returned counter holds the number of queries.
func startServiceDNS(t *testing.T, port int, configList []byte, params ...byte) (*resolver.Endpoint, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	queries := new(atomic.Int32)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			if end+5 > n {
				continue
			}
			question := buf[12 : end+5]
			qtype := binary.BigEndian.Uint16(buf[end+1:])
			var data []byte
			switch {
			case qtype == testDNSTypeA:
				data = []byte{127, 0, 0, 1}
			case qtype == testDNSTypeHTTPS && configList != nil:
				data = append(data, 0, 1, 0) // Priority 1, target ".".
				data = append(data, params...)
				data = append(data, 0, 3, 0, 2) // port
				data = appendUint16(data, uint16(port))
				data = append(data, 0, 5) // ech
				data = appendUint16(data, uint16(len(configList)))
				data = append(data, configList...)
			}
			response := append([]byte(nil), buf[:2]...)
			response = append(response, 0x81, 0x80, 0, 1, 0, byte(min(len(data), 1)), 0, 0, 0, 0)
			response = append(response, question...)
			if data != nil {
				response = append(response, 0xc0, 12)
				response = appendUint16(response, qtype)
				response = append(response, 0, 1, 0, 0, 0, 60)
				response = appendUint16(response, uint16(len(data)))
				response = append(response, data...)
			}
			_, _ = conn.WriteTo(response, addr)
		}
	}()
	endpoint, err := resolver.ParseEndpoint(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	return endpoint, queries
}

func doTestRequest(t *testing.T, c *Client, target string) (*http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	req, err := c.NewRequest(ctx, RequestConfig{URL: mustURL(t, target)})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err == nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}
	return resp, err
}

// A SOCKS or HTTPS proxy in the environment must not change the ECH policy of
// an origin that the proxy does not serve.
func TestECHAppliesToDirectRouteWithProxyEnvironment(t *testing.T) {
	origin := newECHTestOrigin(t, nil)
	target := "https://secret.example:" + strconv.Itoa(origin.port(t)) + "/"
	for _, env := range []map[string]string{
		{"HTTP_PROXY": "socks5h://127.0.0.1:1"},
		{"HTTPS_PROXY": "https://127.0.0.1:1", "NO_PROXY": "secret.example"},
	} {
		for _, version := range []core.HTTPVersion{core.HTTPDefault, core.HTTP1} {
			for _, tt := range []struct {
				name       string
				mode       core.ECHMode
				configList []byte
				wantErr    bool
			}{
				{name: "auto with config", mode: core.ECHAuto, configList: origin.configList},
				{name: "auto without config", mode: core.ECHAuto},
				{name: "on with config", mode: core.ECHOn, configList: origin.configList},
				{name: "on without config", mode: core.ECHOn, wantErr: true},
			} {
				t.Run(tt.name, func(t *testing.T) {
					setProxyEnvironment(t, env)
					endpoint, _ := startServiceDNS(t, origin.port(t), tt.configList)
					before := origin.requests.Load()
					c := NewClient(ClientConfig{
						CACerts: []*x509.Certificate{origin.caCert}, ECH: tt.mode, HTTP: version, ResolverEndpoint: endpoint,
					})
					defer c.Close()
					resp, err := doTestRequest(t, c, target)
					if tt.wantErr {
						if err == nil || origin.requests.Load() != before {
							t.Fatalf("Do error = %v after %d requests, want an error before the request", err, origin.requests.Load()-before)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if resp.TLS == nil || resp.TLS.ECHAccepted != (tt.configList != nil) {
						t.Fatalf("TLS state = %+v, want ECH accepted = %t", resp.TLS, tt.configList != nil)
					}
				})
			}
		}
	}
}

func TestECHRejectsRedirectToProxiedOrigin(t *testing.T) {
	server := httptest.NewServer(http.RedirectHandler("https://secret.example/", http.StatusFound))
	defer server.Close()
	setProxyEnvironment(t, map[string]string{"HTTPS_PROXY": "socks5h://127.0.0.1:1"})
	c := NewClient(ClientConfig{ECH: core.ECHOn})
	defer c.Close()
	_, err := doTestRequest(t, c, server.URL)
	if err == nil || !strings.Contains(err.Error(), "ECH is not available through a proxy") {
		t.Fatalf("Do error = %v, want ECH proxy error", err)
	}
}

func TestSOCKS5ConnectTimeoutCoversOriginTLS(t *testing.T) {
	// The proxy accepts CONNECT, but the origin never answers the ClientHello.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
					return
				}
				_, _ = conn.Write([]byte{5, 0})
				if _, err := io.ReadFull(conn, make([]byte, 10)); err != nil {
					return
				}
				_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	for _, scheme := range []string{"socks5", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			c := NewClient(ClientConfig{
				ConnectTimeout: 250 * time.Millisecond, HTTP: core.HTTP1,
				Proxy: &url.URL{Scheme: scheme, Host: listener.Addr().String()},
			})
			defer c.Close()
			start := time.Now()
			_, err := doTestRequest(t, c, "https://192.0.2.1/")
			if elapsed := time.Since(start); err == nil || elapsed > 5*time.Second {
				t.Fatalf("Do error = %v after %s, want a connect timeout", err, elapsed)
			}
		})
	}
}
