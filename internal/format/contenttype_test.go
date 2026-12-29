package format

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSniffContentType(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  ContentType
	}{
		// JSON
		{"json object", []byte(`{"key": "value"}`), TypeJSON},
		{"json array", []byte(`[1, 2, 3]`), TypeJSON},
		{"json with whitespace", []byte("  \n  { \"key\": 1 }"), TypeJSON},
		{"json with bom", []byte("\xEF\xBB\xBF{\"key\": 1}"), TypeJSON},
		{"json array with bom and whitespace", []byte("\xEF\xBB\xBF  [1]"), TypeJSON},

		// XML
		{"xml declaration", []byte(`<?xml version="1.0"?><root/>`), TypeXML},
		{"xml element", []byte(`<root><child/></root>`), TypeXML},
		{"xml with whitespace", []byte("  \n  <?xml version=\"1.0\"?>"), TypeXML},
		{"xml comment", []byte(`<!-- comment --><root/>`), TypeXML},
		{"xml cdata", []byte(`<![CDATA[data]]>`), TypeXML},
		{"xml doctype", []byte(`<!DOCTYPE note SYSTEM "note.dtd">`), TypeXML},
		{"xml unknown element", []byte(`<catalog><book/></catalog>`), TypeXML},

		// HTML
		{"html doctype", []byte(`<!DOCTYPE html><html></html>`), TypeHTML},
		{"html doctype lowercase", []byte(`<!doctype html><html></html>`), TypeHTML},
		{"html tag", []byte(`<html><body></body></html>`), TypeHTML},
		{"head tag", []byte(`<head><title>test</title></head>`), TypeHTML},
		{"body tag", []byte(`<body>content</body>`), TypeHTML},
		{"div tag", []byte(`<div class="test">content</div>`), TypeHTML},
		{"p tag", []byte(`<p>paragraph</p>`), TypeHTML},
		{"span tag", []byte(`<span>text</span>`), TypeHTML},
		{"section tag", []byte(`<section>content</section>`), TypeHTML},
		{"article tag", []byte(`<article>content</article>`), TypeHTML},
		{"html with bom", []byte("\xEF\xBB\xBF<!doctype html>"), TypeHTML},
		{"h1 tag", []byte(`<h1>heading</h1>`), TypeHTML},
		{"table tag", []byte(`<table><tr><td>cell</td></tr></table>`), TypeHTML},
		{"nav tag", []byte(`<nav>navigation</nav>`), TypeHTML},
		{"html self-closing", []byte(`<br/>`), TypeHTML},
		{"html tag with attributes", []byte(`<div id="main">`), TypeHTML},

		// YAML
		{"yaml document start", []byte("---\nkey: value"), TypeYAML},
		{"yaml with whitespace", []byte("  \n  ---\nkey: value"), TypeYAML},
		{"yaml with bom", []byte("\xEF\xBB\xBF---\nkey: value"), TypeYAML},

		// Images
		{"png image", []byte("\x89PNG\r\n\x1a\n"), TypeImage},
		{"jpeg image", []byte("\xff\xd8\xff\xe0"), TypeImage},
		{"gif image", []byte("GIF89a"), TypeImage},
		{"bmp image", []byte("BM\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"), TypeImage},

		// Unknown
		{"empty", []byte{}, TypeUnknown},
		{"plain text", []byte("hello world"), TypeUnknown},
		{"csv-like", []byte("name,age\nalice,30"), TypeUnknown},
		{"number", []byte("12345"), TypeUnknown},
		{"whitespace only", []byte("   \n\t  "), TypeUnknown},
		{"single dash", []byte("-"), TypeUnknown},
		{"two dashes", []byte("--"), TypeUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SniffContentType(tt.input)
			if got != tt.want {
				t.Errorf("SniffContentType(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}

func TestIsHTMLTag(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  bool
	}{
		{"html", []byte("html>"), true},
		{"HTML uppercase", []byte("HTML>"), true},
		{"div with space", []byte("div class=\"x\">"), true},
		{"body end", []byte("body>"), true},
		{"custom tag", []byte("mycomponent>"), false},
		{"partial match", []byte("divider>"), false},
		{"h1", []byte("h1>"), true},
		{"h1 with space", []byte("h1 id=\"x\">"), true},
		{"a tag", []byte("a href=\"/\">"), true},
		{"img self-close", []byte("img/>"), true},
		{"br", []byte("br>"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isHTMLTag(tt.input)
			if got != tt.want {
				t.Errorf("isHTMLTag(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestIsLetter(t *testing.T) {
	tests := []struct {
		c    byte
		want bool
	}{
		{'a', true},
		{'z', true},
		{'A', true},
		{'Z', true},
		{'m', true},
		{'0', false},
		{'!', false},
		{' ', false},
		{'<', false},
	}
	for _, tt := range tests {
		t.Run(string(tt.c), func(t *testing.T) {
			got := isLetter(tt.c)
			if got != tt.want {
				t.Errorf("isLetter(%q) = %v, want %v", tt.c, got, tt.want)
			}
		})
	}
}

func TestGetContentType(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		wantType    ContentType
		wantCharset string
	}{
		{
			name:        "json with charset",
			contentType: "application/json; charset=utf-8",
			wantType:    TypeJSON,
			wantCharset: "utf-8",
		},
		{
			name:        "html with charset",
			contentType: "text/html; charset=iso-8859-1",
			wantType:    TypeHTML,
			wantCharset: "iso-8859-1",
		},
		{
			name:        "json without charset",
			contentType: "application/json",
			wantType:    TypeJSON,
			wantCharset: "",
		},
		{
			name:        "empty content type",
			contentType: "",
			wantType:    TypeUnknown,
			wantCharset: "",
		},
		{
			name:        "xml with charset",
			contentType: "text/xml; charset=windows-1252",
			wantType:    TypeXML,
			wantCharset: "windows-1252",
		},
		{
			name:        "csv with charset",
			contentType: "text/csv; charset=shift_jis",
			wantType:    TypeCSV,
			wantCharset: "shift_jis",
		},
		{
			name:        "grpc json",
			contentType: "application/grpc+json",
			wantType:    TypeGRPC,
			wantCharset: "",
		},
		{
			name:        "grpc with charset",
			contentType: "application/grpc+proto; charset=utf-8",
			wantType:    TypeGRPC,
			wantCharset: "utf-8",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := http.Header{}
			if tt.contentType != "" {
				headers.Set("Content-Type", tt.contentType)
			}
			gotType, gotCharset := GetContentType(headers)
			if gotType != tt.wantType {
				t.Errorf("GetContentType() type = %v, want %v", gotType, tt.wantType)
			}
			if gotCharset != tt.wantCharset {
				t.Errorf("GetContentType() charset = %q, want %q", gotCharset, tt.wantCharset)
			}
		})
	}
}

func TestGetContentTypeXMLImage(t *testing.T) {
	for contentType, want := range map[string]ContentType{
		"image/svg+xml; charset=utf-8": TypeXML,
		"image/png":                    TypeImage,
	} {
		got, _ := GetContentType(http.Header{"Content-Type": {contentType}})
		if got != want {
			t.Errorf("GetContentType(%q) = %v, want %v", contentType, got, want)
		}
	}
}

func TestSniffReaderStopsWhenTypeIsClear(t *testing.T) {
	tests := []struct {
		name   string
		chunks []string
		reads  int
		want   ContentType
	}{
		{"text", []string{"line 1\n", "line 2\n"}, 1, TypeUnknown},
		{"syslog", []string{"<34>Oct 11 ", "su: failed\n"}, 1, TypeUnknown},
		{"json", []string{" \n", "{", "}"}, 2, TypeJSON},
		{"split html", []string{"<!DOC", "TYPE ht", "ml>", "<p>"}, 3, TypeHTML},
		{"split xml tag", []string{"<", "ro", "ot>", "x"}, 3, TypeXML},
		{"yaml", []string{"-", "--\n", "a: 1"}, 2, TypeYAML},
		{"list", []string{"- item\n", "- item\n"}, 1, TypeUnknown},
		{"split png", []string{"\x89PN", "G\r\n\x1a\n", "\x00\x00\x00\rIHDR", "x"}, 3, TypeImage},
		{"split webp", []string{"RIFF", "\x00\x00\x00\x00WEBPVP8 ", "x"}, 2, TypeImage},
		{"text like an image", []string{"G", "ET /\n", "x"}, 2, TypeUnknown},
		{"split byte order mark", []string{"\xef", "\xbb", "\xbf{", "}"}, 3, TypeJSON},
		{"split byte order mark before html", []string{"\xef\xbb", "\xbf<html>", "x"}, 2, TypeHTML},
		{"empty", nil, 1, TypeUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reads := 0
			remaining := tt.chunks
			prefix, got, err := SniffReader(readerFunc(func(p []byte) (int, error) {
				reads++
				if len(remaining) == 0 {
					return 0, io.EOF
				}
				n := copy(p, remaining[0])
				remaining = remaining[1:]
				return n, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want || reads != tt.reads {
				t.Errorf("type = %v after %d reads, want %v after %d", got, reads, tt.want, tt.reads)
			}
			if want := strings.Join(tt.chunks[:len(tt.chunks)-len(remaining)], ""); string(prefix) != want {
				t.Errorf("prefix = %q, want %q", prefix, want)
			}
		})
	}
}

func TestSniffReaderBoundsPrefix(t *testing.T) {
	prefix, _, err := SniffReader(strings.NewReader(strings.Repeat(" ", 4*maxSniffBytes)))
	if err != nil || len(prefix) != maxSniffBytes {
		t.Fatalf("prefix length = %d, %v, want %d", len(prefix), err, maxSniffBytes)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
