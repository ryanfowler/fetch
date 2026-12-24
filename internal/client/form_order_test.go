package client

import (
	"context"
	"io"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestNewRequestKeepsFormFieldOrder(t *testing.T) {
	req, err := NewClient(ClientConfig{}).NewRequest(context.Background(), RequestConfig{
		URL: mustURL(t, "https://example.com"),
		Form: []core.KeyVal[string]{
			{Key: "z", Val: "1"},
			{Key: "a b", Val: "x&y=z+ é"},
			{Key: "z", Val: "2"},
			{Key: "m", Val: ""},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer req.Body.Close()
	data, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	const want = "z=1&a+b=x%26y%3Dz%2B+%C3%A9&z=2&m="
	if string(data) != want {
		t.Fatalf("form body = %q, want %q", data, want)
	}
	if req.ContentLength != int64(len(want)) {
		t.Fatalf("Content-Length = %d, want %d", req.ContentLength, len(want))
	}
}
