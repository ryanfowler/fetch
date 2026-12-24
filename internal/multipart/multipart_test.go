package multipart

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"os"
	"path/filepath"
	"testing"
)

func TestMultipart(t *testing.T) {
	tests := []struct {
		name   string
		fnPre  func(*testing.T) ([]Field, func())
		fnPost func(*testing.T, *multipart.Form)
	}{
		{
			name: "small json file",
			fnPre: func(t *testing.T) ([]Field, func()) {
				t.Helper()

				f, err := os.CreateTemp("", "*.json")
				if err != nil {
					t.Fatalf("unable to create temp file: %s", err.Error())
				}
				defer f.Close()
				f.WriteString(`{"key":"val"}`)

				return []Field{NewField("key1", "@"+f.Name())}, func() {
					os.Remove(f.Name())
				}
			},
			fnPost: func(t *testing.T, f *multipart.Form) {
				t.Helper()

				header := f.File["key1"][0]
				if header.Filename != filepath.Base(header.Filename) {
					t.Fatalf("multipart filename includes path: %q", header.Filename)
				}
				if ct := header.Header.Get("Content-Type"); ct != "application/json" {
					t.Fatalf("unexpected content-type: %q", ct)
				}

				file, err := header.Open()
				if err != nil {
					t.Fatalf("unable to open file: %s", err.Error())
				}
				defer file.Close()

				var buf bytes.Buffer
				buf.ReadFrom(file)
				if buf.String() != `{"key":"val"}` {
					t.Fatalf("unexpected file content: %q", buf.String())
				}
			},
		},
		{
			name: "file uses base name in content disposition",
			fnPre: func(t *testing.T) ([]Field, func()) {
				t.Helper()

				dir := t.TempDir()
				name := filepath.Join(dir, "secret", "report.pdf")
				if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
					t.Fatalf("unable to create temp dir: %s", err.Error())
				}
				if err := os.WriteFile(name, []byte("%PDF-1.7"), 0o644); err != nil {
					t.Fatalf("unable to create temp file: %s", err.Error())
				}

				return []Field{NewField("file", "@"+name)}, nil
			},
			fnPost: func(t *testing.T, f *multipart.Form) {
				t.Helper()

				header := f.File["file"][0]
				if header.Filename != "report.pdf" {
					t.Fatalf("unexpected multipart filename: %q", header.Filename)
				}
				if ct := header.Header.Get("Content-Type"); ct != "application/pdf" {
					t.Fatalf("unexpected content-type: %q", ct)
				}
			},
		},
		{
			name: "file longer than 512 bytes with no extension",
			fnPre: func(t *testing.T) ([]Field, func()) {
				t.Helper()

				f, err := os.CreateTemp("", "")
				if err != nil {
					t.Fatalf("unable to create temp file: %s", err.Error())
				}
				defer f.Close()

				f.WriteString("\xFF\xD8\xFF") // JPEG signature.
				f.Write(make([]byte, 512))

				return []Field{NewField("key1", "@"+f.Name())}, func() {
					os.Remove(f.Name())
				}
			},
			fnPost: func(t *testing.T, f *multipart.Form) {
				t.Helper()

				header := f.File["key1"][0]
				if ct := header.Header.Get("Content-Type"); ct != "image/jpeg" {
					t.Fatalf("unexpected content-type: %q", ct)
				}

				file, err := header.Open()
				if err != nil {
					t.Fatalf("unable to open file: %s", err.Error())
				}
				defer file.Close()

				var buf bytes.Buffer
				buf.ReadFrom(file)

				var exp bytes.Buffer
				exp.WriteString("\xFF\xD8\xFF")
				exp.Write(make([]byte, 512))
				if !bytes.Equal(buf.Bytes(), exp.Bytes()) {
					t.Fatalf("unexpected file content: %q", buf.String())
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input, fn := test.fnPre(t)
			if fn != nil {
				defer fn()
			}

			mp := NewMultipart(input)

			body, err := mp.Open()
			if err != nil {
				t.Fatalf("unable to open multipart: %s", err.Error())
			}
			defer body.Close()

			_, params, err := mime.ParseMediaType(mp.ContentType())
			if err != nil {
				t.Fatalf("unable to parse media type: %s", err.Error())
			}

			var buf bytes.Buffer
			_, err = buf.ReadFrom(body)
			if err != nil {
				t.Fatalf("unable to read from multipart: %s", err.Error())
			}

			form, err := multipart.NewReader(&buf, params["boundary"]).ReadForm(1 << 24)
			if err != nil {
				t.Fatalf("unable to read multipart form: %s", err.Error())
			}

			test.fnPost(t, form)
		})
	}
}

func TestMultipartSanitizesHeaderParameters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.txt")
	if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	data := readMultipartBody(t, NewMultipart([]Field{
		NewField("field\"\r\nInjected", "value"),
		NewField("upload", "@"+path),
	}))
	if bytes.Contains(data, []byte("name=\"field\"\r\nInjected\"")) ||
		bytes.Contains(data, []byte(`filename="report".txt"`)) {
		t.Fatalf("multipart header parameter was not sanitized: %q", data)
	}
	if !bytes.Contains(data, []byte(`name="field___Injected"`)) {
		t.Fatalf("sanitized field name missing from multipart body: %q", data)
	}
	if got := sanitizeHeaderParameter(`report".txt`); got != "report_.txt" {
		t.Fatalf("sanitizeHeaderParameter(filename) = %q, want %q", got, "report_.txt")
	}
	if !bytes.Contains(data, []byte(`filename="report.txt"`)) {
		t.Fatalf("filename missing from multipart body: %q", data)
	}
}

func TestMultipartOpenReplaysWithStableBoundary(t *testing.T) {
	mp := NewMultipart([]Field{
		NewField("field", "value"),
	})

	first := readMultipartBody(t, mp)
	second := readMultipartBody(t, mp)

	if !bytes.Equal(first, second) {
		t.Fatal("multipart Open produced different bodies")
	}
	if !bytes.Contains(first, []byte(`name="field"`)) || !bytes.Contains(first, []byte("value")) {
		t.Fatalf("multipart body missing field: %q", first)
	}
}

func readMultipartBody(t *testing.T, mp *Multipart) []byte {
	t.Helper()

	body, err := mp.Open()
	if err != nil {
		t.Fatalf("unable to open multipart: %s", err.Error())
	}
	defer body.Close()

	raw, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("unable to read multipart: %s", err.Error())
	}
	return raw
}
