package ws

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ryanfowler/fetch/internal/core"
)

func TestPeerCloseWithoutStatusIsNormal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_ = conn.Write(r.Context(), websocket.MessageText, []byte("hello"))
		// This code sends a close frame without a status code.
		_ = conn.Close(websocket.StatusNoStatusRcvd, "")
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	stdout := core.TestPrinter(false).NewWriter(&strings.Builder{})
	if err := Run(ctx, Config{Conn: conn, Stdout: stdout, Stderr: core.TestPrinter(false)}); err != nil {
		t.Fatalf("Run() error = %v, want nil", err)
	}
}

// failedWriteConn fails every write after fail is set. It holds reads until
// a write has failed, so the writer always finds the closed connection first.
type failedWriteConn struct {
	net.Conn
	fail   atomic.Bool
	failed chan struct{}
	once   sync.Once
}

var errBrokenConn = errors.New("broken connection")

func (c *failedWriteConn) Write(p []byte) (int, error) {
	if c.fail.Load() {
		c.once.Do(func() { close(c.failed) })
		return 0, errBrokenConn
	}
	return c.Conn.Write(p)
}

func (c *failedWriteConn) Read(p []byte) (int, error) {
	if c.fail.Load() {
		<-c.failed
	}
	return c.Conn.Read(p)
}

func TestPipedWriteErrorPrefersPeerClose(t *testing.T) {
	tests := []struct {
		name    string
		code    websocket.StatusCode // 0 keeps the connection open
		wantErr string
	}{
		{name: "normal closure", code: websocket.StatusNormalClosure},
		{name: "no status", code: websocket.StatusNoStatusRcvd},
		{name: "policy violation", code: websocket.StatusPolicyViolation, wantErr: "bad message"},
		{name: "no close frame", wantErr: "write WebSocket message: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			start := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer conn.CloseNow()
				select {
				case <-start:
				case <-ctx.Done():
					return
				}
				_ = conn.Write(ctx, websocket.MessageText, []byte("reply"))
				if tt.code != 0 {
					reason := "bad message"
					if tt.code == websocket.StatusNoStatusRcvd {
						reason = ""
					}
					_ = conn.Close(tt.code, reason)
				}
				<-ctx.Done()
			}))
			defer server.Close()
			defer cancel()

			var clientConn *failedWriteConn
			transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				var dialer net.Dialer
				conn, err := dialer.DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				clientConn = &failedWriteConn{Conn: conn, failed: make(chan struct{})}
				return clientConn, nil
			}}
			conn, _, err := websocket.Dial(ctx, server.URL, &websocket.DialOptions{HTTPClient: &http.Client{Transport: transport}})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseNow()
			clientConn.fail.Store(true)
			close(start)

			var stdout strings.Builder
			err = Run(ctx, Config{
				Conn:   conn,
				Stdin:  strings.NewReader("line\n"),
				Stdout: core.TestPrinter(false).NewWriter(&stdout),
				Stderr: core.TestPrinter(false),
			})
			if tt.wantErr == "" && err != nil {
				t.Fatalf("Run() error = %v, want nil", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("Run() error = %v, want %q", err, tt.wantErr)
			}
			if stdout.String() != "reply\n" {
				t.Fatalf("stdout = %q, want the message before the close", stdout.String())
			}
		})
	}
}
