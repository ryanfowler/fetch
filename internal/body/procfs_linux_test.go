package body

import (
	"io"
	"os"
	"testing"
)

func TestFileBodyReadsProcFile(t *testing.T) {
	const path = "/proc/version"
	want, err := os.ReadFile(path)
	if err != nil {
		t.Skip(err)
	}
	b, err := NewFile(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if got := b.ContentLength(); got != -1 {
		t.Errorf("content length = %d, want unknown", got)
	}
	for range 2 {
		stream, err := b.Replay()
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(stream)
		_ = stream.Close()
		if err != nil || string(got) != string(want) {
			t.Fatalf("body = %q, %v, want %q", got, err, want)
		}
	}
}
