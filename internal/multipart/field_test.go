package multipart

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMultipartFieldHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		field Field
		want  string // The headers and content of the part.
	}{
		{"text", NewField("x", "v"), "Content-Disposition: form-data; name=\"x\"\r\n\r\nv\r\n"},
		{"text with type", Field{Name: "x", Value: "v", ContentType: "a/b"}, "Content-Disposition: form-data; name=\"x\"\r\nContent-Type: a/b\r\n\r\nv\r\n"},
		{"text with filename", Field{Name: "x", Value: "v", Filename: "q.png"}, "Content-Disposition: form-data; name=\"x\"; filename=\"q.png\"\r\nContent-Type: image/png\r\n\r\nv\r\n"},
		{"text that starts with @", Field{Name: "x", Value: "@v"}, "Content-Disposition: form-data; name=\"x\"\r\n\r\n@v\r\n"},
		{"file without filename", Field{Name: "x", Value: path, File: true}, "Content-Disposition: form-data; name=\"x\"\r\n\r\nhello\r\n"},
		{"file with filename and type", Field{Name: "x", Value: path, File: true, Filename: "q", ContentType: "a/b"}, "Content-Disposition: form-data; name=\"x\"; filename=\"q\"\r\nContent-Type: a/b\r\n\r\nhello\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := string(readMultipartBody(t, NewMultipart([]Field{tt.field})))
			_, part, _ := strings.Cut(got, "\r\n")
			if !strings.HasPrefix(part, tt.want+"--") {
				t.Fatalf("part = %q, want %q", part, tt.want)
			}
		})
	}
}
