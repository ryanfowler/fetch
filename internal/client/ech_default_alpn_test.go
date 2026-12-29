package client

import (
	"crypto/x509"
	"errors"
	"strconv"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

// An HTTPS record supports http/1.1 unless it has no-default-alpn, so its ECH
// configuration applies to TCP connections.
func TestECHUsesDefaultALPN(t *testing.T) {
	origin := newECHTestOrigin(t, nil)
	target := "https://secret.example:" + strconv.Itoa(origin.port(t)) + "/"
	h3 := []byte("\x00\x01\x00\x03\x02h3")
	h3AndH2 := []byte("\x00\x01\x00\x06\x02h3\x02h2")
	noDefault := []byte("\x00\x02\x00\x00")
	for _, tt := range []struct {
		name      string
		params    []byte
		version   core.HTTPVersion
		wantProto string // Empty means that no ECH configuration applies.
	}{
		{"h3 and h2 with HTTP/1", h3AndH2, core.HTTP1, "HTTP/1.1"},
		{"h3 with HTTP/1", h3, core.HTTP1, "HTTP/1.1"},
		{"h3 with default", h3, core.HTTPDefault, "HTTP/2.0"},
		{"h3 with HTTP/2", h3, core.HTTP2, ""},
		{"h3 and h2 without default with HTTP/1", append(h3AndH2, noDefault...), core.HTTP1, ""},
		{"h3 and h2 without default with default", append(h3AndH2, noDefault...), core.HTTPDefault, "HTTP/2.0"},
		{"h3 without default with default", append(h3, noDefault...), core.HTTPDefault, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setProxyEnvironment(t, nil)
			cacheDir := t.TempDir()
			for _, name := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData"} {
				t.Setenv(name, cacheDir)
			}
			endpoint, _ := startServiceDNS(t, origin.port(t), origin.configList, tt.params...)
			// ECH=on uses only TCP and fails without a configuration.
			c := NewClient(ClientConfig{CACerts: []*x509.Certificate{origin.caCert}, ECH: core.ECHOn, HTTP: tt.version, ResolverEndpoint: endpoint})
			defer c.Close()
			resp, err := doTestRequest(t, c, target)
			if tt.wantProto == "" {
				if !errors.Is(err, ErrECHConfigUnavailable) {
					t.Fatalf("Do error = %v, want %v", err, ErrECHConfigUnavailable)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !resp.TLS.ECHAccepted || resp.Proto != tt.wantProto {
				t.Fatalf("ECH accepted = %t with %s, want true with %s", resp.TLS.ECHAccepted, resp.Proto, tt.wantProto)
			}
		})
	}
}
