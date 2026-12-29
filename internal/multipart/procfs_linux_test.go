package multipart

import (
	"bytes"
	"os"
	"testing"
)

func TestMultipartReadsProcFile(t *testing.T) {
	want, err := os.ReadFile("/proc/version")
	if err != nil {
		t.Skip(err)
	}
	mp := NewMultipart([]Field{{Name: "file", Value: "/proc/version", File: true, Filename: "version"}})
	if got := readMultipartBody(t, mp); !bytes.Contains(got, want) {
		t.Fatalf("body = %q, want it to contain %q", got, want)
	}
}
