package format

import (
	"strings"
	"testing"

	"github.com/yuin/goldmark/v2/ast"
	"github.com/yuin/goldmark/v2/extension"
	"github.com/yuin/goldmark/v2/parser"
	"github.com/yuin/goldmark/v2/renderer/html"
)

// FuzzMarkdownParserMatchesGoldmark compares the parser with the default parsers
// of goldmark.
func FuzzMarkdownParserMatchesGoldmark(f *testing.F) {
	label := strings.Repeat("a b\n", 248)
	for _, seed := range []string{
		"# h\n\n- a\n- b\n\n> q\n\n```go\nx\n```\n\n    code\n\n***\n\nset\n===\n\n<b>x</b> <https://a.b> `c` *e* **s** ~~d~~\n\n<div>\n</div>\n",
		"| a | b |\n|---|---|\n| [x] | ![y](z) |\n\n[x]: /x\n",
		"[a]\n[a][b]\n[a][]\n![a]\n[a\nb]\n[ ]\n[]\n[][a]\n\n[a]: /a\n[b]: /b 't'\n[a b]: /c\n",
		"> [a\n>   b]\n> x ![a\n> b][]\n\n[a b]: /c\n",
		"- [a\n\tb]\n  [c [a b] d]\n\n[a b]: /c\n",
		"[" + label + "x]\n\n[" + label + "x]: /long\n",
		"[" + label + "xyzw 1234]\n\n[" + label + "xyzw 1234]: /too-long\n",
		// The part that ends in a title must not lose the title.
		"[a] [b] [c]\n\n[a]: /a\n'one\n[x]: y\ntwo\n'\n[b]: /b\n'three\n[c]: /c\n",
		"[a] [b]\n\n[a]: /a\n[b]:\n/b\n(\n\n[c\nd]: /c\ntext\n[e]: /e\n",
		"[a]\n\n[a]: /1\n[a]: /2 'x' y\n   [b]: /b\n    [c]: /c\n",
		"[a] [b] [c]\n\n[a]: /a\n\t[b]: /b\n \t [c]: /c\n\ttext\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, src string) {
		defaults := parser.New(parser.WithExtensions(extension.NewStrikethroughParser(), extension.NewTableParser()))
		want := markdownHTML(t, src, defaults.Parse([]byte(src)))
		for _, lines := range []int{1, 2, 3, maxMarkdownDefinitionLines} {
			got := markdownHTML(t, src, newMarkdownParser([]byte(src), lines).Parse([]byte(src)))
			if got != want {
				t.Fatalf("parts of %d lines: HTML of %q = %q, want %q", lines, src, got, want)
			}
		}
	})
}

func markdownHTML(t *testing.T, src string, document ast.Node) string {
	t.Helper()
	var out strings.Builder
	if err := html.New(html.WithUnsafe()).Render(&out, []byte(src), document); err != nil {
		t.Fatal(err)
	}
	return out.String()
}
