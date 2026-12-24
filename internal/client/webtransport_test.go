package client

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptrace"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/ryanfowler/fetch/internal/resolver"
)

func TestWebTransportDialUsesDefaultPort(t *testing.T) {
	for _, tt := range []struct{ addr, host, port string }{
		{"origin.test", "origin.test", "443"},
		{"origin.test:", "origin.test", "443"},
		{"origin.test:8443", "origin.test", "8443"},
		{"[2001:db8::1]", "2001:db8::1", "443"},
		{"[2001:db8::1]:8443", "2001:db8::1", "8443"},
	} {
		t.Run(tt.addr, func(t *testing.T) {
			// The static address avoids DNS queries.
			c := NewClient(ClientConfig{
				WebTransport: true,
				Resolve:      []resolver.ResolveEntry{{Host: tt.host, Port: tt.port, IP: net.ParseIP("127.0.0.1")}},
			})
			defer c.Close()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var address string
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				ConnectStart: func(_, addr string) {
					address = addr
					cancel() // Nothing listens, so do not wait for an answer.
				},
			})
			conn, err := c.webTransportDial(ctx, tt.addr, &tls.Config{}, &quic.Config{})
			if err == nil {
				_ = conn.CloseWithError(0, "")
				t.Fatal("dial succeeded after cancellation")
			}
			if want := net.JoinHostPort("127.0.0.1", tt.port); address != want {
				t.Fatalf("connect address = %q, want %q (dial error: %v)", address, want, err)
			}
		})
	}
}
