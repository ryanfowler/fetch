package fetch

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"testing"
	"time"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestFetchTimeoutDoesNotLimitPagerAfterResponse(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	t.Setenv("PAGER", "sh -c 'cat >/dev/null; sleep 1.5'")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "complete")
	}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	code, err := fetch(t.Context(), &Request{
		Pager:         core.PagerOn,
		PrinterHandle: core.NewHandle(core.ColorOff),
		Timeout:       time.Second,
		URL:           u,
		Verbosity:     core.VSilent,
	})
	if err != nil || code != 0 {
		t.Fatalf("fetch() = %d, %v, want success", code, err)
	}
}

func TestOutputContext(t *testing.T) {
	timeout := errors.New("request timed out")
	start := func(done bool) (output context.Context, stopCaller, passDeadline context.CancelFunc) {
		caller, stopCaller := context.WithCancel(t.Context())
		request, cancel := context.WithCancelCause(withCallerContext(caller))
		output, stopOutput := outputContext(request, func() bool { return done })
		t.Cleanup(stopOutput)
		return output, stopCaller, func() { cancel(timeout) }
	}

	output, stopCaller, passDeadline := start(false)
	passDeadline()
	<-output.Done()
	if got := context.Cause(output); got != timeout {
		t.Fatalf("cause during the response = %v, want the timeout", got)
	}
	stopCaller()

	output, stopCaller, passDeadline = start(true)
	passDeadline()
	select {
	case <-output.Done():
		t.Fatal("the deadline stopped the output of a complete response")
	case <-time.After(50 * time.Millisecond):
	}
	stopCaller()
	<-output.Done()
}
