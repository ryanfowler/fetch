package client

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type closeCounter struct {
	io.Reader
	open   *atomic.Int32
	closed atomic.Bool
}

func (c *closeCounter) Close() error {
	if !c.closed.Swap(true) {
		c.open.Add(-1)
	}
	return nil
}

func TestRedirectClosesEveryBodyStream(t *testing.T) {
	for _, test := range []struct {
		name         string
		status       int
		maxRedirects int
	}{
		{"307", http.StatusTemporaryRedirect, 5},
		{"302", http.StatusFound, 5},
		{"303", http.StatusSeeOther, 5},
		{"redirects disabled", http.StatusTemporaryRedirect, 0},
		{"redirect limit", http.StatusTemporaryRedirect, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if len(r.URL.Path) < 4 {
					http.Redirect(w, r, r.URL.Path+"a", test.status)
				}
			}))
			defer server.Close()

			c := NewClient(ClientConfig{Redirects: &test.maxRedirects})
			defer c.Close()
			var open atomic.Int32
			newBody := func() (io.ReadCloser, error) {
				open.Add(1)
				return &closeCounter{Reader: strings.NewReader("data"), open: &open}, nil
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, server.URL+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Body, _ = newBody()
			req.GetBody, req.ContentLength = newBody, 4

			resp, err := c.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if wantErr := test.maxRedirects == 1; (err != nil) != wantErr {
				t.Fatalf("Do() error = %v, want an error: %t", err, wantErr)
			}
			// The transport can close the last stream after Do returns.
			for deadline := time.Now().Add(5 * time.Second); open.Load() != 0; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("%d body streams are still open", open.Load())
				}
			}
		})
	}
}
