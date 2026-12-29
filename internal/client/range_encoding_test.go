package client

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestRangeOfCompressibleResponse(t *testing.T) {
	plain := bytes.Repeat([]byte("hello world "), 1000)
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(plain)
	_ = w.Close()
	encoded := buf.Bytes()
	var accept string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept = r.Header.Get("Accept-Encoding")
		content := plain
		if strings.Contains(accept, "gzip") || r.URL.Path == "/always-gzip" {
			content = encoded
			w.Header().Set("Content-Encoding", "gzip")
		}
		if r.URL.Path == "/always-206" {
			w.WriteHeader(http.StatusPartialContent)
		}
		if r.URL.Path == "/ignore-range" || r.URL.Path == "/always-206" {
			_, _ = w.Write(content)
			return
		}
		http.ServeContent(w, r, "x.txt", time.Time{}, bytes.NewReader(content))
	}))
	defer server.Close()

	for _, test := range []struct {
		name   string
		path   string
		config RequestConfig
		accept string
		want   []byte
	}{
		{name: "start", config: RequestConfig{Range: []string{"0-9"}}, accept: "identity", want: plain[:10]},
		{name: "middle", config: RequestConfig{Range: []string{"10-19"}}, accept: "identity", want: plain[10:20]},
		{name: "header", config: RequestConfig{Headers: []core.KeyVal[string]{{Key: "range", Val: "bytes=10-19"}}}, accept: "identity", want: plain[10:20]},
		{name: "compression off", config: RequestConfig{Range: []string{"10-19"}, Compression: core.CompressionOff}, want: plain[10:20]},
		{name: "explicit mode", config: RequestConfig{Range: []string{"10-19"}, Compression: core.CompressionGzip}, accept: "gzip", want: encoded[10:20]},
		{name: "explicit header", config: RequestConfig{Range: []string{"0-9"}, Headers: []core.KeyVal[string]{{Key: "Accept-Encoding", Val: "gzip"}}}, accept: "gzip", want: encoded[:10]},
		{name: "ignored range", path: "/ignore-range", config: RequestConfig{Range: []string{"0-9"}, Compression: core.CompressionGzip}, accept: "gzip", want: plain},
		{name: "ignored encoding", path: "/always-gzip", config: RequestConfig{Range: []string{"10-19"}}, accept: "identity", want: encoded[10:20]},
		{name: "partial response without a range", path: "/always-206", config: RequestConfig{Compression: core.CompressionGzip}, accept: "gzip", want: plain},
		{name: "removed range", config: RequestConfig{Range: []string{"10-19"}, RemoveHeaders: []string{"range"}, Compression: core.CompressionAuto}, accept: "gzip, br, zstd", want: plain},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := NewClient(ClientConfig{HTTP: core.HTTP1})
			defer c.Close()
			test.config.URL = mustURL(t, server.URL+test.path)
			req, err := c.NewRequest(t.Context(), test.config)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := AutomaticCompressionEnabled(req), test.accept == "gzip, br, zstd"; got != want {
				t.Errorf("AutomaticCompressionEnabled() = %v, want %v", got, want)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			// Without a header, net/http adds none: automatic decoding is off.
			if accept != test.accept {
				t.Errorf("Accept-Encoding = %q, want %q", accept, test.accept)
			}
			if !bytes.Equal(got, test.want) {
				t.Errorf("body = %q, want %q", got, test.want)
			}
		})
	}
}
