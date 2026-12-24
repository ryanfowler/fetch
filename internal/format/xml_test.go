package format

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestFormatXML(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:    "valid simple xml",
			input:   "<root><child>text</child></root>",
			wantErr: false,
		},
		{
			name:    "valid nested xml",
			input:   "<a><b><c>text</c></b></a>",
			wantErr: false,
		},
		{
			name:    "valid xml with attributes",
			input:   `<root attr="value"><child id="1">text</child></root>`,
			wantErr: false,
		},
		{
			name:    "malformed xml extra closing tag at start",
			input:   "</foo><bar></bar>",
			wantErr: true, // XML decoder catches this
		},
		{
			name:    "malformed xml extra closing tag at end",
			input:   "<a></a></a>",
			wantErr: true, // XML decoder catches this
		},
		{
			name:    "malformed xml multiple extra closing tags",
			input:   "</x></y></z>",
			wantErr: true, // XML decoder catches this
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.NewHandle(core.ColorOff).Stderr()
			err := FormatXML([]byte(tt.input), p)
			if (err != nil) != tt.wantErr {
				t.Errorf("FormatXML() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestFormatXMLOutput(t *testing.T) {
	input := "<root><child>text</child></root>"
	p := core.NewHandle(core.ColorOff).Stderr()
	err := FormatXML([]byte(input), p)
	if err != nil {
		t.Fatalf("FormatXML() error = %v", err)
	}

	output := string(p.Bytes())
	if !strings.Contains(output, "<root>") {
		t.Errorf("output should contain <root>, got: %s", output)
	}
	if !strings.Contains(output, "</root>") {
		t.Errorf("output should contain </root>, got: %s", output)
	}
	if !strings.Contains(output, "text") {
		t.Errorf("output should contain text, got: %s", output)
	}
}

func TestFormatXMLSanitizesUntrustedContent(t *testing.T) {
	p := core.TestPrinter(false)
	if err := FormatXML([]byte("<root><!--\x1b]0;pwned\x07--></root>"), p); err != nil {
		t.Fatal(err)
	}
	got := string(p.Bytes())
	if strings.ContainsRune(got, '\x1b') || strings.ContainsRune(got, '\x07') {
		t.Fatalf("unsafe control character survived: %q", got)
	}
	if !strings.Contains(got, `\x1b]0;pwned\x07`) {
		t.Fatalf("sanitized comment missing from output: %q", got)
	}
}

func TestFormatXMLLimitsNestingDepth(t *testing.T) {
	input := strings.Repeat("<a>", core.MaxFormatterNestingDepth+1) +
		strings.Repeat("</a>", core.MaxFormatterNestingDepth+1)
	p := core.TestPrinter(false)

	err := FormatXML([]byte(input), p)
	if !errors.Is(err, core.ErrLimitExceeded) {
		t.Fatalf("FormatXML() error = %v, want nesting limit error", err)
	}
	if got := len(p.Bytes()); got != 0 {
		t.Fatalf("FormatXML() wrote %d bytes after nesting limit", got)
	}
}

func TestFormatXMLLimitsOutput(t *testing.T) {
	input := "<root>" + strings.Repeat("x", core.MaxFormattedBodyBytes+1) + "</root>"
	p := core.TestPrinter(false)

	err := FormatXML([]byte(input), p)
	if !errors.Is(err, core.ErrLimitExceeded) {
		t.Fatalf("FormatXML() error = %v, want output limit error", err)
	}
	if got := len(p.Bytes()); got != 0 {
		t.Fatalf("FormatXML() wrote %d bytes after output limit", got)
	}
}

func TestEscapeXMLString(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "ascii no escape needed",
			input: "hello world",
			want:  "hello world",
		},
		{
			name:  "with ampersand",
			input: "foo & bar",
			want:  "foo &amp; bar",
		},
		{
			name:  "with less than",
			input: "a < b",
			want:  "a &lt; b",
		},
		{
			name:  "with greater than",
			input: "a > b",
			want:  "a &gt; b",
		},
		{
			name:  "with quotes",
			input: `"quoted"`,
			want:  "&quot;quoted&quot;",
		},
		{
			name:  "with single quotes",
			input: "'quoted'",
			want:  "&apos;quoted&apos;",
		},
		{
			name:  "with tab",
			input: "a\tb",
			want:  "a&#x9;b",
		},
		{
			name:  "with newline",
			input: "a\nb",
			want:  "a&#xA;b",
		},
		{
			name:  "with carriage return",
			input: "a\rb",
			want:  "a&#xD;b",
		},
		{
			name:  "unicode chars",
			input: "日本語",
			want:  "日本語",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.NewHandle(core.ColorOff).Stderr()
			escapeXMLString(p, tt.input)
			got := string(p.Bytes())
			if got != tt.want {
				t.Errorf("escapeXMLString() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatXMLNamespacesAndText(t *testing.T) {
	input := `<s:Envelope xmlns="urn:d" xmlns:s="urn:s"><s:Body s:id="1" id="2">` +
		`<m xml:lang="en" t="a&#10;b">line 1` + "\n\tline 2&#13;" + `</m></s:Body></s:Envelope>`
	want := `<s:Envelope xmlns="urn:d" xmlns:s="urn:s">
  <s:Body s:id="1" id="2">
    <m xml:lang="en" t="a&#xA;b">line 1
	line 2&#xD;</m>
  </s:Body>
</s:Envelope>
`
	p := core.TestPrinter(false)
	if err := FormatXML([]byte(input), p); err != nil {
		t.Fatal(err)
	}
	if got := string(p.Bytes()); got != want {
		t.Fatalf("FormatXML() = %q, want %q", got, want)
	}
}

func TestFormatXMLKeepsWhitespaceThatIsContent(t *testing.T) {
	tests := []struct{ name, input, want string }{
		{
			"text with elements",
			"<r><p>un<b>believ</b>able <i>x</i>\n <i>y</i></p><q><z/></q></r>",
			"<r>\n  <p>un<b>believ</b>able <i>x</i>\n <i>y</i></p>\n  <q>\n    <z></z>\n  </q>\n</r>\n",
		},
		{
			"element without text in an element with text",
			"<p>a<b><i>b</i><i>c</i></b></p>",
			"<p>a<b><i>b</i><i>c</i></b></p>\n",
		},
		{
			"text after the child elements",
			"<p><b/> <i/> a</p>",
			"<p><b></b> <i></i> a</p>\n",
		},
		{
			"text with a comment and an instruction",
			"<p>a<!--c-->b<?t d?>c</p>",
			"<p>a<!--c-->b<?t d?>c</p>\n",
		},
		{
			"text with CDATA",
			"<p>a<![CDATA[ b ]]>c</p>",
			"<p>a b c</p>\n",
		},
		{
			"no text",
			"<r> <!--c--> <a/>\n<?t d?> </r>",
			"<r>\n  <!--c-->\n  <a></a>\n  <?t d?>\n</r>\n",
		},
		{
			"layout around the text of an element",
			"<r><a>\n\tx y\n</a></r>",
			"<r>\n  <a>x y</a>\n</r>\n",
		},
		{
			"no-break space and referenced carriage return",
			"<r><a>\u00a0</a><b> &#13;x&#160; </b></r>",
			"<r>\n  <a>\u00a0</a>\n  <b>&#xD;x\u00a0</b>\n</r>\n",
		},
		{
			"processing instruction",
			"<?a  b=\"x  y\"\n c='1  \"2\"' = d  e=f \"g  h?><r/>",
			"<?a b=\"x  y\"\n c='1  \"2\"' = d  e=f \"g  h?>\n<r></r>\n",
		},
		{
			"processing instruction without data",
			"<?a?><r/>",
			"<?a?>\n<r></r>\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			if err := FormatXML([]byte(tt.input), p); err != nil {
				t.Fatal(err)
			}
			if got := string(p.Bytes()); got != tt.want {
				t.Errorf("FormatXML() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatXMLRejectsMismatchedTags(t *testing.T) {
	for _, input := range []string{"<a>", "<a></b>", "<a><b></a></b>", "<x:a></y:a>", "<a></x:a>"} {
		p := core.TestPrinter(false)
		if err := FormatXML([]byte(input), p); err == nil {
			t.Errorf("FormatXML(%q) = %q, want an error", input, p.Bytes())
		}
	}
}

func TestFormatXMLKeepsTokens(t *testing.T) {
	inputs := []string{
		`<?xml version="1.0"?><!DOCTYPE r><r><!-- c --><a/><b c="&lt;&quot;&amp;">x &lt; y</b></r>`,
		`<rss xmlns:atom="urn:a"><atom:link href="u?a=1&amp;b=2"/><content:encoded><![CDATA[<p>a & b</p>]]></content:encoded></rss>`,
		"<p>one <b>two</b> three\nfour</p>",
		`<svg xmlns="s" xmlns:xlink="x"><use xlink:href="#a"/></svg>`,
	}
	for _, input := range inputs {
		p := core.TestPrinter(false)
		if err := FormatXML([]byte(input), p); err != nil {
			t.Fatal(err)
		}
		got, want := xmlTokens(t, string(p.Bytes())), xmlTokens(t, input)
		if !slices.Equal(got, want) {
			t.Errorf("tokens of FormatXML(%q) = %q, want %q", input, got, want)
		}
	}
}

// xmlTokens describes the tokens of input without the whitespace around text,
// which the formatter can change.
func xmlTokens(t *testing.T, input string) []string {
	t.Helper()
	var tokens []string
	dec := xml.NewDecoder(strings.NewReader(input))
	for {
		tok, err := dec.RawToken()
		if errors.Is(err, io.EOF) {
			return tokens
		}
		if err != nil {
			t.Fatal(err)
		}
		if text, ok := tok.(xml.CharData); ok {
			tok = xml.CharData(bytes.TrimSpace(text))
			if len(bytes.TrimSpace(text)) == 0 {
				continue
			}
		}
		tokens = append(tokens, fmt.Sprintf("%T %+q", tok, tok))
	}
}
