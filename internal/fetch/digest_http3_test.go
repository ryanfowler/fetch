package fetch

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/ryanfowler/fetch/internal/client"
	"github.com/ryanfowler/fetch/internal/core"
)

// The Digest replay reuses the context and body of Response.Request after it
// drains the challenge.
func TestDigestReplayOverHTTP3(t *testing.T) {
	certServer := httptest.NewUnstartedServer(nil)
	certServer.StartTLS()
	tlsConfig := http3.ConfigureTLSConfig(certServer.TLS)
	certServer.Close()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{TLSConfig: tlsConfig, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		data, _ := io.ReadAll(req.Body)
		if !validRedirectDigest(req, "test", "nonce") {
			w.Header().Set("WWW-Authenticate", `Digest realm="test", nonce="nonce", qop="auth"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "challenge")
			return
		}
		_, _ = w.Write(data)
	})}
	go func() { _ = server.Serve(udp) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = udp.Close()
	})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+udp.LocalAddr().String()+"/", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	c := client.NewClient(client.ClientConfig{HTTP: core.HTTP3, Insecure: true})
	defer c.Close()
	resp, err := doOnce(&Request{Digest: &core.KeyVal[string]{Key: "user", Val: "pass"}}, c, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(got) != "payload" {
		t.Fatalf("response = %d %q, %v, want 200 %q", resp.StatusCode, got, err, "payload")
	}
}
