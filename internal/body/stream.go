package body

import (
	"io"
	"sync/atomic"
)

// Stream is a single-read response pipeline. Tee writers observe the bytes
// as they pass through; consumers never need to reread the response body.
// AddTee must be called before concurrent reads begin.
type Stream struct {
	source io.ReadCloser
	tees   []io.Writer
	atEOF  atomic.Bool
}

func NewStream(source io.ReadCloser) *Stream {
	return &Stream{source: source}
}

// AddTee adds a synchronous observer. A writer error is returned to the
// consumer, while the source remains closed by Stream.Close.
func (s *Stream) AddTee(w io.Writer) {
	if w != nil {
		s.tees = append(s.tees, w)
	}
}

func (s *Stream) Read(p []byte) (int, error) {
	n, readErr := s.source.Read(p)
	if readErr == io.EOF {
		s.atEOF.Store(true)
	}
	for _, tee := range s.tees {
		if n == 0 {
			break
		}
		written, err := tee.Write(p[:n])
		if err != nil {
			return n, err
		}
		if written != n {
			return n, io.ErrShortWrite
		}
	}
	return n, readErr
}

// AtEOF reports whether the consumer read the complete body. The trailers of a
// response are available only then. It is safe to call AtEOF during a Read.
func (s *Stream) AtEOF() bool { return s.atEOF.Load() }

func (s *Stream) Close() error { return s.source.Close() }

// ProgressBytes forwards an optional byte counter from the source. Decoding
// response bodies can expose wire-byte progress even though Stream returns
// decoded bytes to its consumer.
func (s *Stream) ProgressBytes() (int64, bool) {
	counter, ok := s.source.(interface{ ProgressBytes() (int64, bool) })
	if !ok {
		return 0, false
	}
	return counter.ProgressBytes()
}
