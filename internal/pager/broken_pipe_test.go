package pager

import (
	"context"
	"errors"
	"io"
	"strings"
	"syscall"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

type brokenPipe struct{}

func (brokenPipe) Read([]byte) (int, error)  { return 0, syscall.EPIPE }
func (brokenPipe) Write([]byte) (int, error) { return 0, syscall.EPIPE }

func TestStreamContextIdentifiesBrokenPipeSource(t *testing.T) {
	ctx := context.Background()
	for _, src := range []io.Reader{strings.NewReader("text"), io.NopCloser(strings.NewReader("text"))} {
		err := StreamContext(ctx, src, core.PagerOff, false, false, brokenPipe{})
		if !errors.Is(err, core.ErrOutputClosed) || !errors.Is(err, syscall.EPIPE) {
			t.Errorf("output error = %v, want ErrOutputClosed", err)
		}
	}
	for _, src := range []io.Reader{brokenPipe{}, io.NopCloser(brokenPipe{})} {
		err := StreamContext(ctx, src, core.PagerOff, false, false, io.Discard)
		if errors.Is(err, core.ErrOutputClosed) || !errors.Is(err, syscall.EPIPE) {
			t.Errorf("source error = %v, want a plain EPIPE", err)
		}
	}
	if err := pagerResult(syscall.EPIPE, nil, false); !errors.Is(err, syscall.EPIPE) {
		t.Errorf("source error with a pager = %v, want EPIPE", err)
	}
	if err := pagerResult(core.OutputError(syscall.EPIPE), nil, false); err != nil {
		t.Errorf("closed pager input = %v, want nil", err)
	}
}
