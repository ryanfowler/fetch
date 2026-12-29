package client

import (
	"bytes"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/ryanfowler/fetch/internal/core"
	"github.com/ryanfowler/fetch/internal/resolver"
)

// plainNameListener records when a connection shows secret.example in
// cleartext.
type plainNameListener struct {
	net.Listener
	readDelay time.Duration
	mu        sync.Mutex
	seen      []time.Time
}

type plainNameConn struct {
	net.Conn
	listener *plainNameListener
}

func (l *plainNameListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &plainNameConn{Conn: conn, listener: l}, nil
}

func (c *plainNameConn) Read(p []byte) (int, error) {
	time.Sleep(c.listener.readDelay)
	n, err := c.Conn.Read(p)
	if bytes.Contains(p[:n], []byte("secret.example")) {
		c.listener.mu.Lock()
		c.listener.seen = append(c.listener.seen, time.Now())
		c.listener.mu.Unlock()
	}
	return n, err
}

func (l *plainNameListener) times() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]time.Time(nil), l.seen...)
}

// serviceRecord returns HTTPS record data with priority 1, target ".", and
// params, which must be in key order.
func serviceRecord(params ...[]byte) []byte {
	return append([]byte{0, 1, 0}, bytes.Join(params, nil)...)
}

func serviceParam(key uint16, value []byte) []byte {
	return append(appendUint16(appendUint16(nil, key), uint16(len(value))), value...)
}

// The origin name must not be in cleartext before HTTPS discovery has shown
// whether the origin has an ECH configuration.
func TestAutomaticECHDoesNotShowNameBeforeDiscovery(t *testing.T) {
	const discoveryDelay = 200 * time.Millisecond
	for _, tt := range []struct {
		name      string
		mode      core.ECHMode
		config    bool
		rcode     byte
		static    bool
		wantErr   error
		wantPlain bool
	}{
		{name: "auto with config", mode: core.ECHAuto, config: true},
		{name: "on with config", mode: core.ECHOn, config: true},
		{name: "auto without config", mode: core.ECHAuto, wantPlain: true},
		{name: "auto after server failure", mode: core.ECHAuto, rcode: 2, wantPlain: true},
		{name: "on without config", mode: core.ECHOn, wantErr: ErrECHConfigUnavailable},
		{name: "on with static address", mode: core.ECHOn, static: true, wantErr: ErrECHConfigUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			listener := &plainNameListener{Listener: raw}
			origin := newECHTestOrigin(t, listener)
			port := origin.port(t)
			dns := automaticH3DNS{httpsDelay: discoveryDelay, httpsRCode: tt.rcode}
			if tt.config {
				dns.https = [][]byte{serviceRecord(serviceParam(3, appendUint16(nil, uint16(port))), serviceParam(5, origin.configList))}
			}
			cfg := ClientConfig{CACerts: []*x509.Certificate{origin.caCert}, ECH: tt.mode, ResolverEndpoint: dns.start(t)}
			if tt.static {
				cfg.Resolve = []resolver.ResolveEntry{{Host: "secret.example", Port: strconv.Itoa(port), IP: net.IPv4(127, 0, 0, 1)}}
			}
			c, _ := newAutomaticH3TestClient(t, cfg)

			start := time.Now()
			resp, err := doTestRequest(t, c, "https://secret.example:"+strconv.Itoa(port)+"/")
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Do error = %v, want %v", err, tt.wantErr)
			}
			if err == nil && (resp.TLS == nil || resp.TLS.ECHAccepted != tt.config) {
				t.Errorf("TLS state = %+v, want ECH accepted = %t", resp.TLS, tt.config)
			}
			plain := listener.times()
			if (len(plain) > 0) != tt.wantPlain {
				t.Errorf("the server saw the origin name in cleartext %d times, want any = %t", len(plain), tt.wantPlain)
			}
			for _, seen := range plain {
				if elapsed := seen.Sub(start); elapsed < discoveryDelay {
					t.Errorf("the server saw the origin name after %s, before discovery finished", elapsed)
				}
			}
		})
	}
}

// A service without an ECH configuration must not get the origin name if
// another service of the origin has one.
func TestAutomaticECHSkipsHTTP3ServiceWithoutConfig(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Give an HTTP/3 attempt the time to start before TCP can win.
	origin := newECHTestOrigin(t, &plainNameListener{Listener: raw, readDelay: 5 * cachedH3Grace})
	dns := automaticH3DNS{https: [][]byte{
		serviceRecord(serviceParam(1, []byte("\x02h2")), serviceParam(3, appendUint16(nil, uint16(origin.port(t)))), serviceParam(5, origin.configList)),
		serviceRecord(serviceParam(1, []byte("\x02h3")), serviceParam(3, appendUint16(nil, uint16(udp.LocalAddr().(*net.UDPAddr).Port)))),
	}}
	c, _ := newAutomaticH3TestClient(t, ClientConfig{CACerts: []*x509.Certificate{origin.caCert}, ECH: core.ECHAuto, ResolverEndpoint: dns.start(t)})
	resp, err := doTestRequest(t, c, "https://secret.example:"+strconv.Itoa(origin.port(t))+"/")
	if err != nil {
		t.Fatal(err)
	}
	if !resp.TLS.ECHAccepted {
		t.Error("ECH was not accepted")
	}
	_ = udp.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, _, err := udp.ReadFrom(make([]byte, 2048)); err == nil {
		t.Errorf("the HTTP/3 service without ECH got a packet of %d bytes", n)
	}
}
