package client

import (
	"context"
	"net"
	"testing"
	"time"
)

type deadlineRecorder struct {
	net.Conn
	deadline time.Time
}

func (c *deadlineRecorder) SetDeadline(t time.Time) error { c.deadline = t; return nil }
func (c *deadlineRecorder) Write(p []byte) (int, error)   { return len(p), nil }
func (c *deadlineRecorder) Close() error                  { return nil }

func TestConnectDeadlineCoversHelloRetryRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	recorder := &deadlineRecorder{}
	conn := newConnectDeadlineConn(recorder, ctx, func() {})
	defer conn.Close()

	// After a HelloRetryRequest, crypto/tls writes a change cipher spec record
	// alone, and then the second ClientHello.
	for _, record := range [][]byte{
		{0x16, 0x03, 0x01, 0x00, 0x01, 0x01},
		{0x14, 0x03, 0x03, 0x00, 0x01, 0x01},
		{0x16, 0x03, 0x03, 0x00, 0x01, 0x01},
	} {
		if _, err := conn.Write(record); err != nil {
			t.Fatal(err)
		}
		if recorder.deadline.IsZero() {
			t.Fatalf("record type %#x cleared the connect deadline", record[0])
		}
	}
	if _, err := conn.Write([]byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x01}); err != nil {
		t.Fatal(err)
	}
	if !recorder.deadline.IsZero() {
		t.Fatal("an application record did not clear the connect deadline")
	}
}
