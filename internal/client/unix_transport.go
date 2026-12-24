package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"

	"github.com/ryanfowler/fetch/internal/core"
)

var errECHUnixSocket = errors.New("ECH is required but is not available over a Unix socket")

// newUnixSocketTransport returns a transport that sends every request over
// cfg.UnixSocket. The socket replaces name resolution, proxies, ECH discovery,
// and automatic HTTP/3, so no request can leave it.
func newUnixSocketTransport(cfg ClientConfig, tlsConfig *tls.Config) http.RoundTripper {
	rt := &http.Transport{
		DisableCompression: true,
		Protocols:          &http.Protocols{},
		TLSClientConfig:    tlsConfig.Clone(),
		DialContext: wrapDialWithConnectTimeout(func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", cfg.UnixSocket)
		}, cfg.ConnectTimeout),
	}
	if cfg.ECH == core.ECHOn {
		// Fail at the TLS dial. Cleartext requests have no ClientHello, and a
		// redirect can change the scheme.
		rt.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, errECHUnixSocket
		}
	}
	if cfg.HTTP == core.HTTP2 {
		if cfg.H2C {
			rt.Protocols.SetUnencryptedHTTP2(true)
			return restrictHTTP2Scheme(rt, "http")
		}
		rt.Protocols.SetHTTP2(true)
		return restrictHTTP2Scheme(rt, "https")
	}
	rt.Protocols.SetHTTP1(true)
	rt.Protocols.SetHTTP2(cfg.HTTP != core.HTTP1)
	return rt
}
