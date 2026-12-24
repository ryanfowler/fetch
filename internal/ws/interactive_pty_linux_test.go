//go:build linux

package ws

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ryanfowler/fetch/internal/core"
	"golang.org/x/sys/unix"
)

// ptySession runs an interactive session on a test pty.
type ptySession struct {
	controller *os.File
	runDone    chan error

	mu     sync.Mutex
	output bytes.Buffer
}

// startPTYSession starts Run with a pty as the terminal. It answers the
// cursor position request with typedAhead followed by a position.
func startPTYSession(t *testing.T, ctx context.Context, conn *websocket.Conn, typedAhead string) *ptySession {
	t.Helper()
	controller, tty := openTestPTY(t)
	if err := unix.IoctlSetWinsize(int(controller.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 80}); err != nil {
		t.Fatal(err)
	}
	stdout, err := os.OpenFile(tty.Name(), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	previousIn, previousOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = tty, stdout
	t.Cleanup(func() {
		os.Stdin, os.Stdout = previousIn, previousOut
		stdout.Close()
	})

	s := &ptySession{controller: controller, runDone: make(chan error, 1)}
	go func() {
		buf := make([]byte, 4096)
		answered := false
		for {
			n, err := controller.Read(buf)
			s.mu.Lock()
			s.output.Write(buf[:n])
			ask := !answered && bytes.Contains(s.output.Bytes(), []byte("\x1b[6n"))
			s.mu.Unlock()
			if ask {
				answered = true
				_, _ = controller.WriteString(typedAhead + "\x1b[1;1R")
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		s.runDone <- Run(ctx, Config{Conn: conn, IsInteractive: true, Stdout: core.TestPrinter(false), Stderr: core.TestPrinter(false)})
	}()
	return s
}

func (s *ptySession) wait(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case err := <-s.runDone:
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
	case <-ctx.Done():
		t.Fatal("the session did not end")
	}
}

func (s *ptySession) contains(text string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Contains(s.output.String(), text)
}

func dialPTYServer(t *testing.T, ctx context.Context, handler func(*websocket.Conn)) *websocket.Conn {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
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

func TestInteractiveShowsEveryMessageAndEndsOnPeerClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	want := []string{"push-0", "push-1", "push-2", "push-3", "push-4"}
	conn := dialPTYServer(t, ctx, func(conn *websocket.Conn) {
		for _, message := range want {
			if err := conn.Write(ctx, websocket.MessageText, []byte(message)); err != nil {
				return
			}
		}
		_ = conn.Close(websocket.StatusNormalClosure, "")
	})

	session := startPTYSession(t, ctx, conn, "")
	session.wait(t, ctx)
	// The pty delivers the last output asynchronously.
	for _, message := range want {
		for !session.contains(message) {
			if ctx.Err() != nil {
				t.Fatalf("message %q was not shown", message)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

func TestInteractiveSendsAllPastedLines(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	want := []string{"early", "one", "", "two", "three"}
	received := make(chan []string, 1)
	conn := dialPTYServer(t, ctx, func(conn *websocket.Conn) {
		var messages []string
		for {
			typ, data, err := conn.Read(ctx)
			if err != nil {
				received <- messages
				return
			}
			messages = append(messages, string(data))
			if conn.Write(ctx, typ, data) != nil {
				received <- messages
				return
			}
		}
	})

	// "early" is typed before the session is ready, the rest in one paste.
	// Ctrl+D closes the session after all messages are sent.
	session := startPTYSession(t, ctx, conn, "early\r")
	for !session.contains("connected") {
		if ctx.Err() != nil {
			t.Fatal("the session did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := session.controller.WriteString("one\r\rtwo\rthree\r\x04"); err != nil {
		t.Fatal(err)
	}
	session.wait(t, ctx)
	if got := <-received; !slices.Equal(got, want) {
		t.Fatalf("server received %q, want %q", got, want)
	}
}
