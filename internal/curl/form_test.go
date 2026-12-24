package curl

import (
	"strings"
	"testing"
)

// The expected results agree with curl 8.24.0, except where fetch returns an
// error for syntax that it cannot translate.
func TestParseFormField(t *testing.T) {
	tests := []struct {
		in   string
		want formField
	}{
		{`x=v`, formField{Name: "x", Value: "v"}},
		{`x=`, formField{Name: "x"}},
		{`x=a=b`, formField{Name: "x", Value: "a=b"}},
		{`x= a ;type=t/p`, formField{Name: "x", Value: "a", ContentType: "t/p"}},
		{`x=a;b`, formField{Name: "x", Value: "a"}},
		{`x=v;filename;type`, formField{Name: "x", Value: "v"}},
		{`x=v;type=a/b;filename`, formField{Name: "x", Value: "v", ContentType: "a/b;filename"}},
		{`x=v;`, formField{Name: "x", Value: "v"}},
		{`x="a;b"`, formField{Name: "x", Value: "a;b"}},
		{`x=" a "`, formField{Name: "x", Value: " a "}},
		{`x="ab"c;type=t/p`, formField{Name: "x", Value: "ab", ContentType: "t/p"}},
		{`x="a\"\\\n"`, formField{Name: "x", Value: `a"\\n`}},
		{`x="open;type=t/p`, formField{Name: "x", Value: `"open`, ContentType: "t/p"}},
		{`x="@lit"`, formField{Name: "x", Value: "@lit"}},
		{`x= @lit`, formField{Name: "x", Value: "@lit"}},
		{`x=v,w`, formField{Name: "x", Value: "v,w"}},
		{`x=v;filename=q;type=a/b`, formField{Name: "x", Value: "v", Filename: "q", ContentType: "a/b"}},
		{`x=v; TYPE=a/b; Filename= q `, formField{Name: "x", Value: "v", Filename: "q", ContentType: "a/b"}},
		{`x=v;foo;type=a/b;bar;filename=z`, formField{Name: "x", Value: "v", Filename: "z", ContentType: "a/b;bar"}},
		{`x=v;type=a/b;type=c/d`, formField{Name: "x", Value: "v", ContentType: "a/b;type=c/d"}},
		{`x=v;type=a/b; charset=q ;filename=k`, formField{Name: "x", Value: "v", Filename: "k", ContentType: "a/b; charset=q"}},
		{`x=@a.bin;type=text/plain;charset=utf-8;filename="a b"`, formField{Name: "x", Value: "a.bin", Kind: FormFile, Filename: "a b", ContentType: "text/plain;charset=utf-8"}},
		{`x=@"we;ird,.txt"`, formField{Name: "x", Value: "we;ird,.txt", Kind: FormFile}},
		{`x=<in.txt;type=a/b`, formField{Name: "x", Value: "in.txt", Kind: FormFileText, ContentType: "a/b"}},
	}
	for _, tt := range tests {
		got, err := parseFormField(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("parseFormField(%q) = %+v, %v; want %+v", tt.in, got, err, tt.want)
		}
	}

	errors := []struct{ in, want string }{
		{`novalue`, "NAME=CONTENT"},
		{`x=(`, "nested multipart"},
		{`x=@-`, "stdin"},
		{`x=<-`, "stdin"},
		{`x=@a,b`, "multiple files"},
		{`x=@"a,b`, "multiple files"},
		{`x=v;headers="X: y"`, "headers parameter"},
		{`x=v;encoder=base64`, "encoder parameter"},
		{`x=v;type=`, "invalid type"},
		{`x=v;type="a/b"`, "invalid type"},
		{"x=v;type=a/b\r\nInjected: 1", "invalid type"},
		{`x=v;filename=`, "empty filename"},
	}
	for _, tt := range errors {
		if _, err := parseFormField(tt.in); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("parseFormField(%q) error = %v, want text %q", tt.in, err, tt.want)
		}
	}
}

func TestParseHeaderForms(t *testing.T) {
	tests := []struct {
		in   string
		want Header
	}{
		{"X: v", Header{Name: "X", Value: "v"}},
		{"X:", Header{Name: "X", Remove: true}},
		{"X:  ", Header{Name: "X", Remove: true}},
		{"X;", Header{Name: "X"}},
		{"X;a: b", Header{Name: "X;a", Value: "b"}},
	}
	for _, tt := range tests {
		if got, err := parseHeader(tt.in); err != nil || got != tt.want {
			t.Errorf("parseHeader(%q) = %+v, %v; want %+v", tt.in, got, err, tt.want)
		}
	}
	for _, in := range []string{"X", "X; v", "X;;", ":", ";", " : v"} {
		if _, err := parseHeader(in); err == nil {
			t.Errorf("parseHeader(%q) succeeded, want an error", in)
		}
	}
}

func TestParseGetWithHead(t *testing.T) {
	for command, want := range map[string]string{
		"curl -G -I -d a=1 https://example.com":     "HEAD",
		"curl -I -G https://example.com":            "HEAD",
		"curl -G -d a=1 https://example.com":        "GET",
		"curl -G -I -X OPTIONS https://example.com": "OPTIONS",
	} {
		r, err := Parse(command)
		if err != nil {
			t.Fatal(err)
		}
		if r.Method != want {
			t.Errorf("%s: method = %q, want %q", command, r.Method, want)
		}
	}
}
