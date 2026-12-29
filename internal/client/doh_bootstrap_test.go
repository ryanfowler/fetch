package client

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryanfowler/fetch/internal/core"
)

// The hostname of a DoH endpoint must be resolved by the platform resolver. A
// lookup through the endpoint itself would need the endpoint again, forever.
func TestDoHEndpointIsNotResolvedThroughItself(t *testing.T) {
	doh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		w.Header().Set("Content-Type", "application/dns-json")
		if r.URL.Query().Get("type") != "A" {
			_, _ = io.WriteString(w, `{"Status":0}`)
			return
		}
		_, _ = io.WriteString(w, `{"Status":0,"Answer":[{"name":"target.example","type":1,"data":"127.0.0.1"}]}`)
	}))
	defer doh.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	proxyURL, connects := startSOCKS5Relay(t)

	for _, tt := range []struct {
		name         string
		explicit     *url.URL
		env          map[string]string
		wantConnects int32
	}{
		{"DoH through SOCKS5", proxyURL, nil, 2},
		{"direct DoH beside a SOCKS5 proxy", nil, map[string]string{"ALL_PROXY": proxyURL.String(), "NO_PROXY": "doh.example"}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setProxyEnvironment(t, tt.env)
			connects.Store(0)
			var mu sync.Mutex
			var systemLookups []string
			c := NewClient(ClientConfig{
				HTTP:      core.HTTP1,
				Proxy:     tt.explicit,
				DNSServer: withHost(t, doh.URL, "doh.example"),
				SystemLookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
					mu.Lock()
					defer mu.Unlock()
					systemLookups = append(systemLookups, host)
					return []net.IPAddr{{IP: net.IPv4(127, 0, 0, 1)}}, nil
				},
			})
			defer c.Close()

			// Stop a recursion early, before it starts many goroutines.
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var lookups atomic.Int32
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{DNSStart: func(httptrace.DNSStartInfo) {
				if lookups.Add(1) > 20 {
					cancel()
				}
			}})
			req, err := c.NewRequest(ctx, RequestConfig{URL: withHost(t, target.URL, "target.example")})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("request failed after %d lookups: %v", lookups.Load(), err)
			}
			_ = resp.Body.Close()
			mu.Lock()
			defer mu.Unlock()
			// Concurrent A and AAAA queries can each open a DoH connection.
			if names := slices.Compact(systemLookups); !slices.Equal(names, []string{"doh.example"}) {
				t.Errorf("platform lookups = %v, want only doh.example", names)
			}
			if got := connects.Load(); got < tt.wantConnects || (tt.explicit == nil && got != tt.wantConnects) {
				t.Errorf("proxy connections = %d, want %d", got, tt.wantConnects)
			}
		})
	}
}

// withHost returns rawURL with its hostname replaced. It keeps the port.
func withHost(t *testing.T, rawURL, host string) *url.URL {
	t.Helper()
	u := mustURL(t, rawURL)
	u.Host = net.JoinHostPort(host, u.Port())
	return u
}

// startSOCKS5Relay starts a SOCKS5 proxy that accepts IPv4 destinations. The
// returned counter holds the number of relayed connections.
func startSOCKS5Relay(t *testing.T) (*url.URL, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	connects := new(atomic.Int32)
	relay := func(conn net.Conn) {
		defer conn.Close()
		if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
			return
		}
		_, _ = conn.Write([]byte{5, 0})
		request := make([]byte, 10)
		if _, err := io.ReadFull(conn, request); err != nil || request[3] != 1 {
			return
		}
		port := strconv.Itoa(int(binary.BigEndian.Uint16(request[8:])))
		upstream, err := net.Dial("tcp", net.JoinHostPort(net.IP(request[4:8]).String(), port))
		if err != nil {
			return
		}
		defer upstream.Close()
		connects.Add(1)
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go func() {
			_, _ = io.Copy(upstream, conn)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(conn, upstream)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go relay(conn)
		}
	}()
	return &url.URL{Scheme: "socks5", Host: listener.Addr().String()}, connects
}
