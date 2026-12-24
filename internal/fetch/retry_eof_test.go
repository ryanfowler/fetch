package fetch

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryanfowler/fetch/internal/client"
	"github.com/ryanfowler/fetch/internal/core"
)

func TestIsRetryableErrorConnectionEOF(t *testing.T) {
	for _, cause := range []error{io.EOF, io.ErrUnexpectedEOF} {
		err := &url.Error{Op: "Get", URL: "http://example.com", Err: fmt.Errorf("read response: %w", cause)}
		if !isRetryableError(err) {
			t.Errorf("isRetryableError(%v) = false, want true", err)
		}
		decoderErr := fmt.Errorf("gzip: %w", cause)
		if isRetryableError(decoderErr) {
			t.Errorf("isRetryableError(%v) = true, want false", decoderErr)
		}
	}
}

func TestRetryAfterServerDropsConnection(t *testing.T) {
	tests := []struct {
		name    string
		partial string
		method  string
		unsafe  bool
		want    int32
		wantErr bool
	}{
		{name: "before the response", method: http.MethodGet, want: 2},
		{name: "inside the response header", partial: "HTTP/1.1 200 OK\r\nX-Test: a\r\n", method: http.MethodGet, want: 2},
		{name: "unsafe method", method: http.MethodPost, want: 1, wantErr: true},
		{name: "unsafe method with opt-in", method: http.MethodPost, unsafe: true, want: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) > 1 {
					return
				}
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Errorf("hijack: %v", err)
					return
				}
				_, _ = io.WriteString(conn, tt.partial)
				_ = conn.Close()
			}))
			defer server.Close()

			u, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			c := client.NewClient(client.ClientConfig{})
			defer c.Close()
			req, err := c.NewRequest(context.Background(), client.RequestConfig{Method: tt.method, URL: u})
			if err != nil {
				t.Fatal(err)
			}
			r := &Request{
				Discard:       true,
				Retry:         2,
				RetryDelay:    time.Millisecond,
				RetryUnsafe:   tt.unsafe,
				PrinterHandle: core.NewHandle(core.ColorOff),
				Verbosity:     core.VSilent,
			}
			_, err = retryableRequest(context.Background(), r, c, req)
			if (err != nil) != tt.wantErr {
				t.Fatalf("retryableRequest error = %v, want error %t", err, tt.wantErr)
			}
			if got := requests.Load(); got != tt.want {
				t.Fatalf("requests = %d, want %d", got, tt.want)
			}
		})
	}
}
