package client

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/quic-go/quic-go/http3"
	"github.com/ryanfowler/fetch/internal/core"
	"github.com/ryanfowler/fetch/internal/resolver"
)

func TestRoundTripHTTP3RepeatsBodyError(t *testing.T) {
	reset := &http3.Error{Remote: true, ErrorCode: http3.ErrCodeRequestCanceled}
	for _, tt := range []struct {
		name string
		body io.ReadCloser
		want string
	}{
		{name: "EOF", body: http.NoBody, want: io.EOF.Error()},
		{name: "stream reset", body: &failingReadCloser{err: reset}, want: HTTP3StreamFailure.String()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			transport := h3RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: tt.body, Request: req}, nil
			})
			req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := roundTripHTTP3(transport, req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			for i := range 3 {
				n, err := resp.Body.Read(make([]byte, 8))
				if n != 0 || err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("read %d = %d, %v, want 0, %q", i+1, n, err, tt.want)
				}
			}
		})
	}
}

func TestRoundTripHTTP3ReturnsCallerRequest(t *testing.T) {
	transport := h3RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
	})
	req, err := http.NewRequest(http.MethodPost, "https://example.com/", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := roundTripHTTP3(transport, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.Request != req {
		t.Fatal("response does not reference the caller's request")
	}
	if err := resp.Request.Context().Err(); err != nil {
		t.Fatalf("request context after the response = %v, want active", err)
	}
}

// startHTTP3Server serves handler over HTTP/3. A TCP listener on the same
// port never completes a TLS handshake, so an automatic connection race
// always selects HTTP/3.
func startHTTP3Server(t *testing.T, handler http.HandlerFunc) *url.URL {
	t.Helper()
	certServer := httptest.NewUnstartedServer(nil)
	certServer.StartTLS()
	tlsConfig := http3.ConfigureTLSConfig(certServer.TLS)
	certServer.Close()

	var tcp net.Listener
	var udp net.PacketConn
	for range 20 {
		var err error
		tcp, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udp, err = net.ListenPacket("udp", tcp.Addr().String())
		if err == nil {
			break
		}
		_ = tcp.Close()
	}
	if udp == nil {
		t.Fatal("no port is free for both TCP and UDP")
	}
	server := &http3.Server{Handler: handler, TLSConfig: tlsConfig}
	go func() { _ = server.Serve(udp) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = udp.Close()
		_ = tcp.Close()
	})
	port := tcp.Addr().(*net.TCPAddr).Port
	return &url.URL{Scheme: "https", Host: net.JoinHostPort("h3.test", strconv.Itoa(port)), Path: "/"}
}

func TestHTTP3ResponseBodyDecodesZstd(t *testing.T) {
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, "")
	}
	const want = `{"a":1}`
	var encoded bytes.Buffer
	encoder, err := zstd.NewWriter(&encoded)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = encoder.Write([]byte(want))
	_ = encoder.Close()
	target := startHTTP3Server(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "zstd")
		_, _ = w.Write(encoded.Bytes())
	})

	for _, tt := range []struct {
		name    string
		version core.HTTPVersion
	}{
		{name: "forced", version: core.HTTP3},
		{name: "automatic", version: core.HTTPDefault},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			loopback := net.IPv4(127, 0, 0, 1)
			c := NewClient(ClientConfig{
				HTTP:     tt.version,
				Insecure: true,
				Resolve:  []resolver.ResolveEntry{{Host: target.Hostname(), Port: target.Port(), IP: loopback}},
			})
			defer c.Close()
			if tt.version == core.HTTPDefault {
				transport, ok := c.HTTPClient().Transport.(*redirectCredentialTransport).base.(*automaticHTTP3Transport)
				if !ok {
					t.Skip("automatic HTTP/3 is disabled by the host proxy settings")
				}
				transport.persistent.close()
				transport.persistent = nil
				transport.cache = newAutomaticH3Cache()
				port, _ := strconv.ParseUint(target.Port(), 10, 16)
				transport.cache.addAltSvc(automaticH3CacheKey(target, c.resolver), automaticH3Candidate{
					host: target.Hostname(), port: uint16(port), source: h3SourceAltSvc,
					addresses: []net.IPAddr{{IP: loopback}}, expires: time.Now().Add(time.Hour),
				})
			}
			for range 20 {
				req, err := c.NewRequest(ctx, RequestConfig{URL: target})
				if err != nil {
					t.Fatal(err)
				}
				resp, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.ProtoMajor != 3 || err != nil || string(got) != want {
					t.Fatalf("%s body = %q, %v, want HTTP/3 %q", resp.Proto, got, err, want)
				}
			}
		})
	}
}
