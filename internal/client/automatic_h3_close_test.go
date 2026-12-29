package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryanfowler/fetch/internal/resolver"
)

// automaticH3DNS answers A queries with 127.0.0.1, HTTPS queries with the
// record data in https, and other queries without records. It waits for delay
// before an answer, and drops queries for names in silent.
type automaticH3DNS struct {
	delay      time.Duration
	httpsDelay time.Duration
	httpsRCode byte
	https      [][]byte
	silent     string
}

func (d automaticH3DNS) start(t *testing.T) *resolver.Endpoint {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			end := 12
			for end < n && query[end] != 0 {
				end += int(query[end]) + 1
			}
			if end+5 > n || (d.silent != "" && string(query[13:end]) == d.silent) {
				continue
			}
			question := query[12 : end+5]
			delay, rcode, answers := d.delay, byte(0), [][]byte(nil)
			qtype := binary.BigEndian.Uint16(query[end+1:])
			switch qtype {
			case 1: // A
				answers = [][]byte{{127, 0, 0, 1}}
			case 65: // HTTPS
				delay, rcode, answers = d.httpsDelay, d.httpsRCode, d.https
			}
			response := append([]byte{query[0], query[1], 0x81, 0x80 | rcode, 0, 1, 0, byte(len(answers)), 0, 0, 0, 0}, question...)
			for _, data := range answers {
				response = appendUint16(append(response, 0xc0, 12), qtype)
				response = appendUint16(append(response, 0, 1, 0, 0, 0, 60), uint16(len(data)))
				response = append(response, data...)
			}
			time.AfterFunc(delay, func() { _, _ = conn.WriteTo(response, addr) })
		}
	}()
	endpoint, err := resolver.ParseEndpoint(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	return endpoint
}

// newAutomaticH3TestClient returns a client that uses automatic HTTP/3 and a
// private cache directory.
func newAutomaticH3TestClient(t *testing.T, cfg ClientConfig) (*Client, *automaticHTTP3Transport) {
	t.Helper()
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, "")
	}
	cacheDir := t.TempDir()
	for _, name := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData"} {
		t.Setenv(name, cacheDir)
	}
	c := NewClient(cfg)
	t.Cleanup(func() { _ = c.Close() })
	transport, ok := c.HTTPClient().Transport.(*redirectCredentialTransport).base.(*automaticHTTP3Transport)
	if !ok {
		t.Skip("automatic HTTP/3 is disabled by the host proxy settings")
	}
	return c, transport
}

func startAutomaticH3TLSServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, strconv.Itoa(server.Listener.Addr().(*net.TCPAddr).Port)
}

func TestAutomaticHTTP3ReportsConnectionError(t *testing.T) {
	server, port := startAutomaticH3TLSServer(t, func(http.ResponseWriter, *http.Request) {})
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := strconv.Itoa(closed.Addr().(*net.TCPAddr).Port)
	_ = closed.Close()

	for _, discovery := range []struct {
		name  string
		rcode byte
	}{{name: "no data"}, {name: "server failure", rcode: 2}} {
		t.Run(discovery.name, func(t *testing.T) {
			// The HTTPS answer arrives after the TCP attempt has failed.
			endpoint := automaticH3DNS{httpsDelay: 300 * time.Millisecond, httpsRCode: discovery.rcode}.start(t)
			c, _ := newAutomaticH3TestClient(t, ClientConfig{CACerts: []*x509.Certificate{server.Certificate()}, ResolverEndpoint: endpoint})

			_, err := c.HTTPClient().Get("https://origin.test:" + closedPort + "/")
			var opErr *net.OpError
			if !errors.As(err, &opErr) || opErr.Op != "dial" {
				t.Errorf("closed port error = %v, want TCP dial error", err)
			}
			// The certificate does not cover origin.test.
			_, err = c.HTTPClient().Get("https://origin.test:" + port + "/")
			var hostnameErr x509.HostnameError
			if !errors.As(err, &hostnameErr) {
				t.Errorf("certificate error = %v, want x509.HostnameError", err)
			}
		})
	}
}

func TestAutomaticHTTP3ReportsConnectionErrorAtConnectLimit(t *testing.T) {
	// A cached HTTP/3 alternative that never answers keeps the race open until
	// the connect limit.
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	server, port := startAutomaticH3TLSServer(t, func(http.ResponseWriter, *http.Request) {})
	c, transport := newAutomaticH3TestClient(t, ClientConfig{
		CACerts: []*x509.Certificate{server.Certificate()}, ConnectTimeout: time.Second, ResolverEndpoint: automaticH3DNS{}.start(t),
	})
	target := "https://origin.test:" + port + "/"
	transport.cache.addAltSvc(automaticH3CacheKey(mustURL(t, target), c.resolver), automaticH3Candidate{
		host: "origin.test", port: uint16(silent.LocalAddr().(*net.UDPAddr).Port), source: h3SourceAltSvc,
		addresses: []net.IPAddr{{IP: net.IPv4(127, 0, 0, 1)}}, expires: time.Now().Add(time.Hour),
	})
	_, err = c.HTTPClient().Get(target)
	var hostnameErr x509.HostnameError
	if !errors.As(err, &hostnameErr) {
		t.Fatalf("error = %v, want x509.HostnameError", err)
	}
}

// getAndClose reads a small response, ends its request context, and closes the
// client, as the CLI does. It returns the Alt-Svc candidates that a later
// client loads, and the duration of Close.
func getAndClose(t *testing.T, dns automaticH3DNS, altSvc string) ([]automaticH3Candidate, time.Duration) {
	t.Helper()
	_, port := startAutomaticH3TLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Alt-Svc", altSvc)
		_, _ = io.WriteString(w, "ok")
	})
	c, transport := newAutomaticH3TestClient(t, ClientConfig{Insecure: true, ResolverEndpoint: dns.start(t)})
	target := "https://origin.test:" + port + "/"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	cancel()
	start := time.Now()
	_ = c.Close()
	elapsed := time.Since(start)
	if transport.persistent == nil {
		t.Fatal("the persistent cache is disabled")
	}
	key := automaticH3CacheKey(mustURL(t, target), c.resolver)
	return transport.persistent.load(key, time.Now()), elapsed
}

func TestAltSvcIsSavedBeforeClose(t *testing.T) {
	t.Run("origin host", func(t *testing.T) {
		// The delay exceeds altSvcCloseWait, so this needs the addresses that
		// the TCP connection already resolved.
		got, _ := getAndClose(t, automaticH3DNS{delay: 2 * altSvcCloseWait}, `h3=":8443"; ma=60`)
		if len(got) != 1 || got[0].host != "origin.test" || got[0].port != 8443 {
			t.Fatalf("saved candidates = %+v, want origin.test:8443", got)
		}
	})
	t.Run("other host", func(t *testing.T) {
		// A slow machine can use all of altSvcCloseWait, so allow retries.
		for range 5 {
			got, _ := getAndClose(t, automaticH3DNS{}, `h3="alt.test:8443"; ma=60`)
			if len(got) == 1 && got[0].host == "alt.test" && got[0].port == 8443 {
				return
			}
		}
		t.Fatal("alternative on another host was not saved")
	})
	t.Run("silent resolver", func(t *testing.T) {
		// Without the limit of altSvcCloseWait, Close always waits for the
		// lookup timeout of one second. A slow machine can sometimes take almost
		// as long with the limit, so allow retries.
		var elapsed time.Duration
		for range 5 {
			var got []automaticH3Candidate
			got, elapsed = getAndClose(t, automaticH3DNS{silent: "\x03alt\x04test"[1:]}, `h3="alt.test:8443"; ma=60`)
			if len(got) != 0 {
				t.Fatalf("saved candidates = %+v, want none", got)
			}
			if elapsed <= 800*time.Millisecond {
				return
			}
		}
		t.Fatalf("Close took %s, want a short bound", elapsed)
	})
}

func TestAltSvcIsSavedFromReusedConnection(t *testing.T) {
	var connections, requests atomic.Int32
	_, port := startAutomaticH3TLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		// Only a later response on the same connection has the header.
		if requests.Add(1) == 2 {
			w.Header().Set("Alt-Svc", `h3=":8443"; ma=60`)
		}
		_, _ = io.WriteString(w, "ok")
	})
	// The delay shows that the update does not need a second DNS lookup.
	c, transport := newAutomaticH3TestClient(t, ClientConfig{Insecure: true, ResolverEndpoint: automaticH3DNS{delay: 2 * altSvcCloseWait}.start(t)})
	target := "https://origin.test:" + port + "/"
	for range 2 {
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			if !info.Reused {
				connections.Add(1)
			}
		}})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.HTTPClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	_ = c.Close()
	if got := connections.Load(); got != 1 {
		t.Fatalf("connections = %d, want 1", got)
	}
	got := transport.persistent.load(automaticH3CacheKey(mustURL(t, target), c.resolver), time.Now())
	if len(got) != 1 || got[0].port != 8443 {
		t.Fatalf("saved candidates = %+v, want port 8443", got)
	}
}

func TestAltSvcUsesAddressesOfReplacedConnection(t *testing.T) {
	_, port := startAutomaticH3TLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/close" {
			w.Header().Set("Connection", "close")
			return
		}
		w.Header().Set("Alt-Svc", `h3=":8443"; ma=60`)
	})
	c, transport := newAutomaticH3TestClient(t, ClientConfig{Insecure: true, ResolverEndpoint: automaticH3DNS{}.start(t)})
	base := "https://origin.test:" + port
	key := automaticH3CacheKey(mustURL(t, base), c.resolver)
	get := func(path string) {
		t.Helper()
		resp, err := c.HTTPClient().Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	get("/close")
	// Simulate an origin that had another address for the first connection.
	transport.mu.Lock()
	if transport.tcpTransports[key] == nil {
		t.Error("the TCP transport was not kept")
	}
	transport.tcpOriginAddrs[key] = []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}
	transport.mu.Unlock()
	get("/")
	transport.waitAltSvc()
	got := transport.cache.get(key, time.Now())
	if len(got) != 1 || len(got[0].addresses) != 1 || got[0].addresses[0].IP.String() != "127.0.0.1" {
		t.Fatalf("Alt-Svc candidates = %+v, want address 127.0.0.1", got)
	}
}

func TestAltSvcDoesNotSaveStaticOriginAddress(t *testing.T) {
	origin := mustURL(t, "https://origin.test/")
	res := resolver.New(resolver.Config{
		Resolve: []resolver.ResolveEntry{{Host: "origin.test", Port: "443", IP: net.ParseIP("192.0.2.10")}},
		SystemLookupIPAddr: func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("192.0.2.20")}}, nil
		},
	})
	transport := &automaticHTTP3Transport{resolver: res, cache: newAutomaticH3Cache(), tlsConfig: &tls.Config{}}
	transport.recordAltSvc(t.Context(), origin, []net.IPAddr{{IP: net.ParseIP("192.0.2.10")}}, `h3=":8443"; ma=60`)
	values := transport.cache.get(automaticH3CacheKey(origin, res), time.Now())
	if len(values) != 1 || len(values[0].addresses) != 1 || values[0].addresses[0].IP.String() != "192.0.2.20" {
		t.Fatalf("Alt-Svc candidates = %+v, want the resolved address", values)
	}
}
