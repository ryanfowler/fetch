package fetch

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"syscall"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

type failingBody struct{ err error }

func (r failingBody) Read([]byte) (int, error) { return 0, r.err }

func TestFetchReportsBrokenPipeFromRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	for _, cause := range []error{io.ErrClosedPipe, syscall.EPIPE} {
		// The error does not come from the program's output, so it is a failure.
		code := Fetch(t.Context(), &Request{
			Data:          io.MultiReader(bytes.NewReader([]byte("partial")), failingBody{cause}),
			Method:        http.MethodPost,
			PrinterHandle: core.NewHandle(core.ColorOff),
			URL:           u,
			Verbosity:     core.VSilent,
		})
		if code != 1 {
			t.Errorf("%v: exit code = %d, want 1", cause, code)
		}
	}
}
