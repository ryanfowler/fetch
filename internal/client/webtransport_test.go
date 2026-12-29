package client

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptrace"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/ryanfowler/fetch/internal/core"
	"github.com/ryanfowler/fetch/internal/resolver"
	"golang.org/x/net/dns/dnsmessage"
)

func TestWebTransportDialAddress(t *testing.T) {
	for _, tt := range []struct{ addr, host, port string }{
		{"origin.test", "origin.test", "443"},
		{"origin.test:", "origin.test", "443"},
		{"origin.test:8443", "origin.test", "8443"},
		{testIDN, testIDNASCII, "443"},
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
			var name, address string
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				DNSStart: func(info httptrace.DNSStartInfo) { name = info.Host },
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
			if name != tt.host {
				t.Errorf("DNS name = %q, want %q", name, tt.host)
			}
			if want := net.JoinHostPort("127.0.0.1", tt.port); address != want {
				t.Fatalf("connect address = %q, want %q (dial error: %v)", address, want, err)
			}
		})
	}
}

// ECH discovery must ask for the port of the origin, not for the port of the
// service that the HTTP/3 discovery selected.
func TestWebTransportECHDiscoveryUsesOriginPort(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	names := make(chan string, 16) // of the HTTPS queries
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var message dnsmessage.Message
			if message.Unpack(buf[:n]) != nil || len(message.Questions) != 1 {
				continue
			}
			question := message.Questions[0]
			var body dnsmessage.ResourceBody
			switch question.Type {
			case dnsmessage.TypeA:
				body = &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}
			case dnsmessage.TypeHTTPS:
				names <- question.Name.String()
				// Priority 1, target ".", alpn=h3, port=9443.
				body = &dnsmessage.UnknownResource{Type: question.Type, Data: []byte{0, 1, 0, 0, 1, 0, 3, 2, 'h', '3', 0, 3, 0, 2, 0x24, 0xe3}}
			}
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: message.ID, Response: true}, Questions: message.Questions}
			if body != nil {
				response.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: question.Class, TTL: 60},
					Body:   body,
				}}
			}
			if packet, err := response.Pack(); err == nil {
				_, _ = conn.WriteTo(packet, addr)
			}
		}
	}()
	endpoint, err := resolver.ParseEndpoint(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(ClientConfig{WebTransport: true, ECH: core.ECHAuto, ResolverEndpoint: endpoint})
	defer c.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var address string
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(_, addr string) {
			if addr == conn.LocalAddr().String() {
				return // a DNS query
			}
			address = addr
			cancel() // Nothing listens, so do not wait for an answer.
		},
	})
	quicConn, err := c.webTransportDial(ctx, "origin.test:8443", &tls.Config{}, &quic.Config{})
	if err == nil {
		_ = quicConn.CloseWithError(0, "")
		t.Fatal("dial succeeded after cancellation")
	}
	if want := "127.0.0.1:9443"; address != want {
		t.Errorf("connect address = %q, want %q (dial error: %v)", address, want, err)
	}
	if len(names) != 2 {
		t.Fatalf("got %d HTTPS queries, want 2", len(names))
	}
	want := "_8443._https.origin.test."
	for range 2 {
		if got := <-names; got != want {
			t.Errorf("HTTPS query = %q, want %q", got, want)
		}
	}
}
