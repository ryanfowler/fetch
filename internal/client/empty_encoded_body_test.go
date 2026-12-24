package client

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestDoEncodedBodyWithoutContent(t *testing.T) {
	gzipped := gzipEncode(t, []byte("payload"))
	brotli := []byte("\x0b\x0d\x80this is Brotli encoded data\x03")
	tests := []struct {
		name     string
		encoding string
		body     []byte
		want     string
		wantErr  bool
	}{
		{name: "empty gzip", encoding: "gzip"},
		{name: "empty br", encoding: "br"},
		{name: "empty zstd", encoding: "zstd"},
		{name: "empty stacked", encoding: "gzip, br, gzip"},
		{name: "gzip with content", encoding: "gzip", body: gzipped, want: "payload"},
		{name: "br with content", encoding: "br", body: brotli, want: "this is Brotli encoded data"},
		{name: "truncated gzip header", encoding: "gzip", body: gzipped[:5], wantErr: true},
		{name: "truncated gzip data", encoding: "gzip", body: gzipped[:15], wantErr: true},
		{name: "first byte of br", encoding: "br", body: brotli[:1], wantErr: true},
		{name: "truncated br data", encoding: "br", body: brotli[:10], wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := &trackingReadCloser{Reader: bytes.NewReader(tt.body)}
			c := encodingChainTestClient(body, []string{tt.encoding})
			req, err := c.NewRequest(context.Background(), RequestConfig{
				Method:      http.MethodGet,
				Compression: core.CompressionAuto,
				URL:         mustURL(t, "https://example.com"),
			})
			if err != nil {
				t.Fatal(err)
			}
			var data []byte
			resp, err := c.Do(req)
			if err == nil {
				data, err = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, want error %t", err, tt.wantErr)
			}
			if !tt.wantErr && string(data) != tt.want {
				t.Fatalf("body = %q, want %q", data, tt.want)
			}
			if !body.closed {
				t.Fatal("response body was not closed")
			}
		})
	}
}
