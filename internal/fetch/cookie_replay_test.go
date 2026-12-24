package fetch

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/fetch/internal/client"
	"github.com/ryanfowler/fetch/internal/core"
)

const testDigestChallenge = `Digest realm="test", nonce="abc", qop="auth", algorithm="SHA-256"`

// TestReplaySendsCurrentJarCookiesOnce checks that a request that fetch sends
// again contains each jar cookie once, with its current value, and keeps the
// Cookie header that the caller supplied.
func TestReplaySendsCurrentJarCookiesOnce(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		request Request
		handler func(w http.ResponseWriter, req *http.Request, attempt int)
		want    []string // The Cookie header of each request, in order.
	}{
		{
			name:    "retry",
			path:    "/",
			request: Request{Retry: 2, RetryDelay: time.Millisecond},
			handler: func(w http.ResponseWriter, _ *http.Request, attempt int) {
				if attempt < 3 {
					http.SetCookie(w, &http.Cookie{Name: "jar", Value: fmt.Sprintf("v%d", attempt)})
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			},
			want: []string{"user=u; jar=v0", "user=u; jar=v1", "user=u; jar=v2"},
		},
		{
			name:    "digest",
			path:    "/",
			request: Request{Digest: &core.KeyVal[string]{Key: "user", Val: "pass"}},
			handler: func(w http.ResponseWriter, req *http.Request, _ int) {
				if req.Header.Get("Authorization") == "" {
					http.SetCookie(w, &http.Cookie{Name: "jar", Value: "v1"})
					w.Header().Set("WWW-Authenticate", testDigestChallenge)
					w.WriteHeader(http.StatusUnauthorized)
				}
			},
			want: []string{"user=u; jar=v0", "user=u; jar=v1"},
		},
		{
			name:    "digest after redirect",
			path:    "/start",
			request: Request{Digest: &core.KeyVal[string]{Key: "user", Val: "pass"}},
			handler: func(w http.ResponseWriter, req *http.Request, _ int) {
				if req.URL.Path == "/start" {
					http.SetCookie(w, &http.Cookie{Name: "jar", Value: "v1", Path: "/"})
					http.Redirect(w, req, "/protected", http.StatusFound)
					return
				}
				if req.Header.Get("Authorization") == "" {
					http.SetCookie(w, &http.Cookie{Name: "jar", Value: "v2", Path: "/"})
					w.Header().Set("WWW-Authenticate", testDigestChallenge)
					w.WriteHeader(http.StatusUnauthorized)
				}
			},
			want: []string{"user=u; jar=v0", "user=u; jar=v1", "user=u; jar=v2"},
		},
		{
			name: "uncompressed event stream",
			path: "/",
			handler: func(w http.ResponseWriter, req *http.Request, _ int) {
				w.Header().Set("Content-Type", "text/event-stream")
				if req.Header.Get("Accept-Encoding") != "" {
					http.SetCookie(w, &http.Cookie{Name: "jar", Value: "v1"})
					w.Header().Set("Content-Encoding", "gzip")
					_, _ = w.Write([]byte("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
					return
				}
				_, _ = io.WriteString(w, "data: x\n\n")
			},
			want: []string{"user=u; jar=v0", "user=u; jar=v1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				got = append(got, strings.Join(req.Header.Values("Cookie"), "\n"))
				tt.handler(w, req, len(got))
			}))
			defer server.Close()

			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(server.URL + tt.path)
			if err != nil {
				t.Fatal(err)
			}
			jar.SetCookies(u, []*http.Cookie{{Name: "jar", Value: "v0", Path: "/"}})
			c := client.NewClient(client.ClientConfig{})
			defer c.Close()
			c.SetJar(jar)
			req, err := c.NewRequest(context.Background(), client.RequestConfig{
				URL:     u,
				Headers: []core.KeyVal[string]{{Key: "Cookie", Val: "user=u"}},
			})
			if err != nil {
				t.Fatal(err)
			}

			r := tt.request
			r.Discard = true
			r.PrinterHandle = core.NewHandle(core.ColorOff)
			r.Verbosity = core.VSilent
			code, err := retryableRequest(context.Background(), &r, c, req)
			if err != nil || code != 0 {
				t.Fatalf("retryableRequest = %d, %v", code, err)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("Cookie headers = %q, want %q", got, tt.want)
			}
		})
	}
}
