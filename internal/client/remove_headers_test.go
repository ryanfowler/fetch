package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestNewRequestRemoveHeaders(t *testing.T) {
	var got http.Header
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		got = req.Header
	}))
	defer server.Close()

	names := []string{"accept", "User-Agent", "Accept-Encoding", "Authorization", "X-Config"}
	c := NewClient(ClientConfig{})
	defer c.Close()
	req, err := c.NewRequest(context.Background(), RequestConfig{
		URL:           mustURL(t, server.URL),
		Bearer:        "token",
		Headers:       []core.KeyVal[string]{{Key: "X-Config", Val: "v"}, {Key: "X-Keep", Val: "v"}},
		RemoveHeaders: names,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	for _, name := range names {
		if values, ok := got[http.CanonicalHeaderKey(name)]; ok {
			t.Errorf("%s = %q, want no header", name, values)
		}
	}
	if got.Get("X-Keep") != "v" {
		t.Errorf("X-Keep = %q, want v", got.Get("X-Keep"))
	}
}
