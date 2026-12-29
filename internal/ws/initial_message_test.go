package ws

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ryanfowler/fetch/internal/core"
)

func dialTestServer(t *testing.T, ctx context.Context, handler func(*websocket.Conn)) *websocket.Conn {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		conn.SetReadLimit(-1)
		handler(conn)
	}))
	t.Cleanup(server.Close)
	conn, _, err := websocket.Dial(ctx, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestReadsDuringInitialMessage(t *testing.T) {
	// The server streams the echo, so it stops reading when nobody reads the
	// echo. The message does not fit in the socket buffers.
	initial := bytes.Repeat([]byte("a"), int(core.MaxWebSocketMessageBytes))
	for _, tt := range []struct {
		name  string
		stdin string // also the output after the initial message
	}{
		{name: "no stdin"},
		{name: "stdin", stdin: "one\ntwo\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			conn := dialTestServer(t, ctx, func(conn *websocket.Conn) {
				for {
					typ, reader, err := conn.Reader(ctx)
					if err != nil {
						return
					}
					writer, err := conn.Writer(ctx, typ)
					if err != nil {
						return
					}
					if _, err := io.Copy(writer, reader); err != nil || writer.Close() != nil {
						return
					}
					if tt.stdin == "" {
						_ = conn.Close(websocket.StatusNormalClosure, "")
						return
					}
				}
			})

			var stdout bytes.Buffer
			var output io.Writer = &stdout
			var stdin io.Reader
			if tt.stdin != "" {
				// Run waits only a short time for replies after the end of
				// stdin. Keep stdin open until all the replies arrive, so the
				// result does not depend on the speed of the computer.
				input, inputWriter := io.Pipe()
				defer inputWriter.Close()
				go func() { _, _ = io.WriteString(inputWriter, tt.stdin) }()
				stdin = input
				output = writerFunc(func(p []byte) (int, error) {
					n, err := stdout.Write(p)
					if bytes.HasSuffix(stdout.Bytes(), []byte(tt.stdin)) {
						_ = inputWriter.Close()
					}
					return n, err
				})
			}
			err := Run(ctx, Config{
				Conn:       conn,
				Stdin:      stdin,
				Stdout:     core.TestPrinter(false).NewWriter(output),
				Stderr:     core.TestPrinter(false),
				Format:     core.FormatOff,
				InitialMsg: initial,
			})
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}
			got, ok := bytes.CutPrefix(stdout.Bytes(), append(initial[:len(initial):len(initial)], '\n'))
			if !ok {
				t.Fatalf("stdout has %d bytes and does not start with the initial message", stdout.Len())
			}
			if string(got) != tt.stdin {
				t.Fatalf("stdout after the initial message = %q, want %q", got, tt.stdin)
			}
		})
	}
}

func TestCancellationDuringInitialMessage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The server never reads, so the initial write blocks.
	conn := dialTestServer(t, ctx, func(*websocket.Conn) { <-ctx.Done() })

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	stdin := &blockingReadCloser{blockingReader: newBlockingReader()}
	done := make(chan error, 1)
	go func() {
		done <- Run(runCtx, Config{
			Conn:       conn,
			Stdin:      stdin,
			Stdout:     core.TestPrinter(false),
			Stderr:     core.TestPrinter(false),
			InitialMsg: make([]byte, core.MaxWebSocketMessageBytes),
		})
	}()
	select {
	case err := <-done:
		t.Fatalf("Run() returned before cancellation: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	cancelRun()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() error = %v, want nil", err)
		}
	case <-ctx.Done():
		t.Fatal("Run() did not return after cancellation")
	}
}

func TestInitialReaderErrorSendsNothing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	received := make(chan error, 1)
	conn := dialTestServer(t, ctx, func(conn *websocket.Conn) {
		_, _, err := conn.Read(ctx)
		received <- err
	})
	want := errors.New("read failed")
	err := Run(ctx, Config{
		Conn:          conn,
		Stdin:         strings.NewReader("line\n"),
		Stdout:        core.TestPrinter(false),
		Stderr:        core.TestPrinter(false),
		InitialReader: errReader{err: want},
	})
	if !errors.Is(err, want) {
		t.Fatalf("Run() error = %v, want %v", err, want)
	}
	_ = conn.CloseNow()
	if err := <-received; err == nil {
		t.Fatal("the server received a message")
	}
}
