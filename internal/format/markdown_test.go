package format

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/fetch/internal/core"

	"github.com/mattn/go-runewidth"
	"github.com/yuin/goldmark/v2/ast"
	"github.com/yuin/goldmark/v2/extension"
	east "github.com/yuin/goldmark/v2/extension/ast"
	"github.com/yuin/goldmark/v2/parser"
)

func TestFormatMarkdown(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		// Empty / whitespace inputs
		{name: "empty input", input: "", wantErr: false},
		{name: "only whitespace", input: "   \n\n  \n", wantErr: false},
		{name: "only blank lines", input: "\n\n\n", wantErr: false},

		// ATX headings
		{name: "h1", input: "# Heading 1\n", wantErr: false},
		{name: "h2", input: "## Heading 2\n", wantErr: false},
		{name: "h3", input: "### Heading 3\n", wantErr: false},
		{name: "h4", input: "#### Heading 4\n", wantErr: false},
		{name: "h5", input: "##### Heading 5\n", wantErr: false},
		{name: "h6", input: "###### Heading 6\n", wantErr: false},
		{name: "heading no text", input: "#\n", wantErr: false},
		{name: "not a heading no space", input: "#not a heading\n", wantErr: false},
		{name: "consecutive headings", input: "# First\n## Second\n### Third\n", wantErr: false},

		// Setext headings
		{name: "setext h1", input: "Heading\n=======\n", wantErr: false},
		{name: "setext h2", input: "Heading\n-------\n", wantErr: false},

		// Fenced code blocks
		{name: "backtick fence", input: "```\ncode\n```\n", wantErr: false},
		{name: "tilde fence", input: "~~~\ncode\n~~~\n", wantErr: false},
		{name: "fence with language", input: "```go\nfmt.Println()\n```\n", wantErr: false},
		{name: "unclosed fence", input: "```\ncode\n", wantErr: false},
		{name: "nested backticks in tilde", input: "~~~\n```\ncode\n```\n~~~\n", wantErr: false},
		{name: "empty fence", input: "```\n```\n", wantErr: false},

		// Fenced code block delegation
		{name: "json code block", input: "```json\n{\"key\": \"value\"}\n```\n", wantErr: false},
		{name: "yaml code block", input: "```yaml\nkey: value\n```\n", wantErr: false},
		{name: "xml code block", input: "```xml\n<root/>\n```\n", wantErr: false},
		{name: "html code block", input: "```html\n<div>hello</div>\n```\n", wantErr: false},
		{name: "css code block", input: "```css\nbody { color: red; }\n```\n", wantErr: false},

		// Blockquotes
		{name: "blockquote single line", input: "> hello\n", wantErr: false},
		{name: "blockquote multiple lines", input: "> line1\n> line2\n", wantErr: false},
		{name: "nested blockquote", input: "> > nested\n", wantErr: false},
		{name: "blockquote with inline", input: "> **bold** in quote\n", wantErr: false},

		// Unordered lists
		{name: "dash list", input: "- item1\n- item2\n", wantErr: false},
		{name: "star list", input: "* item1\n* item2\n", wantErr: false},
		{name: "plus list", input: "+ item1\n+ item2\n", wantErr: false},
		{name: "nested list 2-space", input: "- parent\n  - child\n", wantErr: false},
		{name: "nested list 4-space", input: "- parent\n    - child\n", wantErr: false},
		{name: "list with inline", input: "- **bold** item\n", wantErr: false},

		// Ordered lists
		{name: "ordered list", input: "1. first\n2. second\n", wantErr: false},
		{name: "multi-digit ordered", input: "10. item ten\n", wantErr: false},
		{name: "nested ordered", input: "1. parent\n   1. child\n", wantErr: false},

		// Horizontal rules
		{name: "dash rule", input: "---\n", wantErr: false},
		{name: "star rule", input: "***\n", wantErr: false},
		{name: "underscore rule", input: "___\n", wantErr: false},
		{name: "long dash rule", input: "----\n", wantErr: false},
		{name: "spaced dash rule", input: "- - -\n", wantErr: false},
		{name: "spaced star rule", input: "* * *\n", wantErr: false},
		{name: "spaced underscore rule", input: "_ _ _\n", wantErr: false},

		// Inline formatting
		{name: "bold stars", input: "**bold**\n", wantErr: false},
		{name: "bold underscores", input: "__bold__\n", wantErr: false},
		{name: "italic star", input: "*italic*\n", wantErr: false},
		{name: "italic underscore", input: "_italic_\n", wantErr: false},
		{name: "bold italic", input: "***bold italic***\n", wantErr: false},
		{name: "code span", input: "`code`\n", wantErr: false},
		{name: "double backtick code", input: "`` code ``\n", wantErr: false},
		{name: "link", input: "[text](url)\n", wantErr: false},
		{name: "image", input: "![alt](url)\n", wantErr: false},
		{name: "unclosed bold", input: "**text\n", wantErr: false},
		{name: "unclosed italic", input: "*text\n", wantErr: false},
		{name: "unclosed bracket", input: "[text\n", wantErr: false},
		{name: "empty bold", input: "****\n", wantErr: false},
		{name: "markers in code span", input: "`**not bold**`\n", wantErr: false},
		{name: "link with bold text", input: "[**bold**](url)\n", wantErr: false},

		// Strikethrough
		{name: "strikethrough", input: "~~deleted~~\n", wantErr: false},

		// Tables
		{name: "simple table", input: "| A | B |\n|---|---|\n| 1 | 2 |\n", wantErr: false},

		// Autolinks
		{name: "autolink", input: "<http://example.com>\n", wantErr: false},

		// Multi-line constructs
		{name: "multi-line paragraph", input: "Hello\nworld\n", wantErr: false},
		{name: "multi-line link", input: "[link\ntext](url)\n", wantErr: false},

		// Mixed content
		{name: "mixed document", input: "# Title\n\nSome **bold** text.\n\n- item1\n- item2\n\n```\ncode\n```\n\n> quote\n", wantErr: false},

		// Front matter
		{name: "front matter simple", input: "---\ntitle: Hello\n---\n# Body\n", wantErr: false},
		{name: "front matter empty", input: "---\n---\n", wantErr: false},
		{name: "front matter only", input: "---\nkey: value\n---\n", wantErr: false},
		{name: "front matter crlf", input: "---\r\ntitle: Hi\r\n---\r\n# Body\r\n", wantErr: false},
		{name: "front matter unclosed", input: "---\ntitle: Hello\n", wantErr: false},
		{name: "front matter complex yaml", input: "---\ntags:\n  - go\n  - cli\ndate: 2024-01-01\n---\n# Post\n", wantErr: false},

		// Windows line endings
		{name: "crlf", input: "# Hello\r\n\r\nworld\r\n", wantErr: false},

		// Very long line
		{name: "long line", input: strings.Repeat("a", 10000) + "\n", wantErr: false},

		// List immediately after heading
		{name: "heading then list", input: "# Title\n- item\n", wantErr: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			err := FormatMarkdown([]byte(tt.input), p)
			if (err != nil) != tt.wantErr {
				t.Errorf("FormatMarkdown() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestFormatMarkdownHeadingOutput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "h1",
			input: "# Hello",
			want:  "# Hello\n",
		},
		{
			name:  "h2",
			input: "## World",
			want:  "## World\n",
		},
		{
			name:  "h6",
			input: "###### Deep",
			want:  "###### Deep\n",
		},
		{
			name:  "heading no text",
			input: "#",
			want:  "#\n",
		},
		{
			name:  "not a heading",
			input: "#nospace",
			want:  "#nospace\n",
		},
		{
			name:  "setext h1",
			input: "Title\n=====",
			want:  "# Title\n",
		},
		{
			name:  "setext h2",
			input: "Title\n-----",
			want:  "## Title\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			err := FormatMarkdown([]byte(tt.input), p)
			if err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatMarkdownBlockquoteOutput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "simple",
			input: "> hello",
			want:  "> hello\n",
		},
		{
			name:  "nested",
			input: "> > nested",
			want:  "> > nested\n",
		},
		{
			name:  "multi-line blockquote",
			input: "> line1\n> line2",
			want:  "> line1\n> line2\n",
		},
		{
			name:  "heading in blockquote",
			input: "> # Heading",
			want:  "> # Heading\n",
		},
		{
			name:  "heading then paragraph in blockquote",
			input: "> # Title\n>\n> text",
			want:  "> # Title\n> \n> text\n",
		},
		{
			name:  "thematic break in blockquote",
			input: "> ---",
			want:  "> ---\n",
		},
		{
			name:  "fenced code in blockquote",
			input: "> ```\n> code\n> ```",
			want:  "> ```\n> code\n> ```\n",
		},
		{
			name:  "list in blockquote",
			input: "> - a\n> - b",
			want:  "> - a\n> - b\n",
		},
		{
			name:  "nested heading in blockquote",
			input: "> > # Deep",
			want:  "> > # Deep\n",
		},
		{
			name:  "blockquote with multiple block types",
			input: "> # Title\n>\n> text\n>\n> ---",
			want:  "> # Title\n> \n> text\n> \n> ---\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			err := FormatMarkdown([]byte(tt.input), p)
			if err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatMarkdownLimitsBlockquoteOpeners(t *testing.T) {
	for _, separator := range []string{"", " "} {
		t.Run(map[string]string{"": "consecutive", " ": "spaced"}[separator], func(t *testing.T) {
			input := strings.Repeat(">"+separator, maxMarkdownBlockquoteOpeners+100) + "text"
			p := core.TestPrinter(false)
			if err := FormatMarkdown([]byte(input), p); err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}

			want := strings.Repeat("> ", maxMarkdownBlockquoteOpeners) + "text\n"
			if got := string(p.Bytes()); got != want {
				t.Fatalf("FormatMarkdown() output has length %d, want %d", len(got), len(want))
			}
		})
	}
}

func TestFormatMarkdownListOutput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "dash list",
			input: "- item1\n- item2",
			want:  "- item1\n- item2\n",
		},
		{
			name:  "star list",
			input: "* item1\n* item2",
			want:  "* item1\n* item2\n",
		},
		{
			name:  "plus list",
			input: "+ item",
			want:  "+ item\n",
		},
		{
			name:  "nested list",
			input: "- parent\n  - child",
			want:  "- parent\n  - child\n",
		},
		{
			name:  "ordered list",
			input: "1. first\n2. second",
			want:  "1. first\n2. second\n",
		},
		{
			name:  "multi-digit ordered",
			input: "10. item",
			want:  "10. item\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			err := FormatMarkdown([]byte(tt.input), p)
			if err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatMarkdownHorizontalRuleOutput(t *testing.T) {
	// All thematic break forms normalize to "---".
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "dashes", input: "---", want: "---\n"},
		{name: "stars", input: "***", want: "---\n"},
		{name: "underscores", input: "___", want: "---\n"},
		{name: "long dashes", input: "-----", want: "---\n"},
		{name: "spaced dashes", input: "- - -", want: "---\n"},
		{name: "spaced stars", input: "* * *", want: "---\n"},
		{name: "spaced underscores", input: "_ _ _", want: "---\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			err := FormatMarkdown([]byte(tt.input), p)
			if err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatMarkdownDashDashNotRule(t *testing.T) {
	// "--" is too short to be a horizontal rule.
	p := core.TestPrinter(false)
	err := FormatMarkdown([]byte("--"), p)
	if err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	got := string(p.Bytes())
	if got != "--\n" {
		t.Errorf("got %q, want %q", got, "--\n")
	}
}

func TestFormatMarkdownCodeBlockOutput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "simple code block",
			input: "```\nhello\n```",
			want:  "```\nhello\n```\n",
		},
		{
			name:  "tilde fence normalizes to backticks",
			input: "~~~\nhello\n~~~",
			want:  "```\nhello\n```\n",
		},
		{
			name:  "unclosed fence still closes",
			input: "```\nhello",
			want:  "```\nhello\n```\n",
		},
		{
			name:  "empty code block",
			input: "```\n```",
			want:  "```\n```\n",
		},
		{
			name:  "code with language",
			input: "```go\nfmt.Println()\n```",
			want:  "```go\nfmt.Println()\n```\n",
		},
		{
			name:  "fenced code preserves indentation",
			input: "```js\nconst r = await fetch(\n  `https://example.com`,\n  {\n    headers: {\n      Accept: \"text/markdown\",\n    },\n  },\n);\n```",
			want:  "```js\nconst r = await fetch(\n  `https://example.com`,\n  {\n    headers: {\n      Accept: \"text/markdown\",\n    },\n  },\n);\n```\n",
		},
		{
			name:  "indented code block",
			input: "text\n\n    line1\n      line2\n    line3",
			want:  "text\n\nline1\n  line2\nline3\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			err := FormatMarkdown([]byte(tt.input), p)
			if err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatMarkdownInlineOutput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "bold",
			input: "**bold**",
			want:  "bold\n",
		},
		{
			name:  "italic",
			input: "*italic*",
			want:  "italic\n",
		},
		{
			name:  "code span",
			input: "`code`",
			want:  "code\n",
		},
		{
			name:  "link",
			input: "[text](url)",
			want:  "[text](url)\n",
		},
		{
			name:  "image",
			input: "![alt](url)",
			want:  "![alt](url)\n",
		},
		{
			name:  "markers in code span",
			input: "`**not bold**`",
			want:  "**not bold**\n",
		},
		{
			name:  "bold italic",
			input: "***text***",
			want:  "text\n",
		},
		{
			name:  "unclosed bold passthrough",
			input: "**text",
			want:  "**text\n",
		},
		{
			name:  "inline mixed",
			input: "Hello **world** and *foo*",
			want:  "Hello world and foo\n",
		},
		{
			name:  "double backtick code span",
			input: "`` code ``",
			want:  "code\n",
		},
		{
			name:  "multi-line code span preserves indentation",
			input: "``\nconst r = await fetch(\n  `https://example.com`,\n  {\n    headers: {\n      Accept: \"text/markdown\",\n    },\n  },\n);\n``",
			want:  "const r = await fetch(\n  `https://example.com`,\n  {\n    headers: {\n      Accept: \"text/markdown\",\n    },\n  },\n);\n",
		},
		{
			name:  "utf8 plain text",
			input: "café résumé naïve",
			want:  "café résumé naïve\n",
		},
		{
			name:  "utf8 with bold",
			input: "**café**",
			want:  "café\n",
		},
		{
			name:  "utf8 cjk characters",
			input: "Hello 世界",
			want:  "Hello 世界\n",
		},
		{
			name:  "utf8 emoji",
			input: "Hello 👋🌍",
			want:  "Hello 👋🌍\n",
		},
		{
			name:  "strikethrough",
			input: "~~deleted~~",
			want:  "deleted\n",
		},
		{
			name:  "autolink",
			input: "<http://example.com>",
			want:  "<http://example.com>\n",
		},
		{
			name:  "nested emphasis",
			input: "**bold and *italic***",
			want:  "bold and italic\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			err := FormatMarkdown([]byte(tt.input), p)
			if err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatMarkdownColor(t *testing.T) {
	tests := []struct {
		name  string
		input string
		seqs  []string
	}{
		{
			name:  "heading uses bold blue",
			input: "# Title",
			seqs:  []string{"\x1b[1m", "\x1b[34m"},
		},
		{
			name:  "bold text uses bold",
			input: "**bold**",
			seqs:  []string{"\x1b[1m"},
		},
		{
			name:  "italic text uses italic",
			input: "*italic*",
			seqs:  []string{"\x1b[3m"},
		},
		{
			name:  "code span uses cyan",
			input: "`code`",
			seqs:  []string{"\x1b[36m"},
		},
		{
			name:  "link url uses cyan",
			input: "[text](http://example.com)",
			seqs:  []string{"\x1b[36m"},
		},
		{
			name:  "link text uses underline and brackets use dim",
			input: "[text](url)",
			seqs:  []string{"\x1b[4m", "\x1b[2m"},
		},
		{
			name:  "horizontal rule uses dim",
			input: "---",
			seqs:  []string{"\x1b[2m"},
		},
		{
			name:  "blockquote marker uses dim",
			input: "> text",
			seqs:  []string{"\x1b[2m"},
		},
		{
			name:  "blockquote text uses dim",
			input: "> text",
			seqs:  []string{"\x1b[2m text"},
		},
		{
			name:  "list marker uses blue",
			input: "- item",
			seqs:  []string{"\x1b[34m"},
		},
		{
			name:  "ordered list marker uses blue",
			input: "1. item",
			seqs:  []string{"\x1b[34m"},
		},
		{
			name:  "table header uses bold blue",
			input: "| Name |\n| --- |\n| value |",
			seqs:  []string{"\x1b[1m", "\x1b[34m"},
		},
		{
			name:  "strikethrough uses dim",
			input: "~~deleted~~",
			seqs:  []string{"\x1b[2m"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(true)
			err := FormatMarkdown([]byte(tt.input), p)
			if err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			output := string(p.Bytes())
			for _, seq := range tt.seqs {
				if !strings.Contains(output, seq) {
					t.Errorf("output should contain ANSI sequence %q, got: %q", seq, output)
				}
			}
		})
	}
}

func TestFormatMarkdownTerminalLinks(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
		no    []string
	}{
		{
			name:  "link",
			input: "[docs](https://example.com/docs)",
			want:  "\x1b]8;;https://example.com/docs\x1b\\docs\x1b]8;;\x1b\\\n",
			no:    []string{"[", "](https://example.com/docs)"},
		},
		{
			name:  "autolink",
			input: "<https://example.com>",
			want:  "\x1b]8;;https://example.com\x1b\\https://example.com\x1b]8;;\x1b\\\n",
			no:    []string{"<https://example.com>"},
		},
		{
			name:  "image uses alt text",
			input: "![logo](https://example.com/logo.png)",
			want:  "\x1b]8;;https://example.com/logo.png\x1b\\logo\x1b]8;;\x1b\\\n",
			no:    []string{"![", "](https://example.com/logo.png)"},
		},
		{
			name:  "normalizes escaped destination punctuation",
			input: `[x](https://example.com/a\)b)`,
			want:  "\x1b]8;;https://example.com/a)b\x1b\\x\x1b]8;;\x1b\\\n",
		},
		{
			name:  "email autolink",
			input: "<user@example.com>",
			want:  "\x1b]8;;mailto:user@example.com\x1b\\user@example.com\x1b]8;;\x1b\\\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestTerminalPrinter(false)
			if err := FormatMarkdown([]byte(tt.input), p); err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
			for _, unwanted := range tt.no {
				if strings.Contains(got, unwanted) {
					t.Errorf("output contains Markdown syntax %q: %q", unwanted, got)
				}
			}
		})
	}
}

func TestFormatMarkdownTerminalLinksRejectUnsafeSchemes(t *testing.T) {
	for _, scheme := range []string{"javascript", "data", "file"} {
		t.Run(scheme, func(t *testing.T) {
			input := "[open](" + scheme + ":value)"
			p := core.TestTerminalPrinter(false)
			if err := FormatMarkdown([]byte(input), p); err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			if strings.Contains(got, "\x1b]8;;") {
				t.Fatalf("unsafe scheme emitted OSC 8 hyperlink: %q", got)
			}
			if !strings.Contains(got, scheme+":value") {
				t.Fatalf("fallback output = %q, missing destination", got)
			}
		})
	}
}

func TestFormatMarkdownTerminalLinksFallback(t *testing.T) {
	for _, useColor := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "colored"}[useColor], func(t *testing.T) {
			p := core.TestPrinter(useColor)
			if err := FormatMarkdown([]byte("[docs](https://example.com/docs)"), p); err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			for _, part := range []string{"[", "docs", "](", "https://example.com/docs", ")"} {
				if !strings.Contains(got, part) {
					t.Fatalf("non-terminal output = %q, missing %q", got, part)
				}
			}
			if strings.Contains(got, "\x1b]8;;") {
				t.Fatalf("non-terminal output contains OSC 8 hyperlink: %q", got)
			}
		})
	}
}

func TestFormatMarkdownTerminalPresentation(t *testing.T) {
	input := "# Title\n\n> quote\n\n- first\n- second"
	p := core.TestTerminalPrinter(false)
	if err := FormatMarkdown([]byte(input), p); err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	if got, want := string(p.Bytes()), "Title\n\n│ quote\n\n• first\n• second\n"; got != want {
		t.Fatalf("terminal output = %q, want %q", got, want)
	}
}

func TestFormatMarkdownWrapsTerminalProseToDisplayWidth(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	input := "one two three four five six seven eight nine ten"
	if err := FormatMarkdownWithOptions([]byte(input), p, MarkdownOptions{MaxWidth: 20}); err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}

	for _, line := range visibleMarkdownLines(string(p.Bytes())) {
		if width := runewidth.StringWidth(line); width > 20 {
			t.Errorf("line width = %d, want <= 20: %q", width, line)
		}
	}
	if got := string(p.Bytes()); !strings.Contains(got, "one two three four\n") {
		t.Errorf("wrapped output lost the first line: %q", got)
	}
}

func TestMarkdownWidthDefaultsToTerminalWidthOr100(t *testing.T) {
	tests := []struct {
		name          string
		maxWidth      int
		terminalWidth int
		want          int
	}{
		{name: "narrow terminal", terminalWidth: 80, want: 80},
		{name: "wide terminal", terminalWidth: 120, want: 100},
		{name: "terminal unavailable", want: 100},
		{name: "explicit width", maxWidth: 40, terminalWidth: 120, want: 40},
		{name: "explicit width capped by terminal", maxWidth: 120, terminalWidth: 80, want: 80},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := markdownWidth(tt.maxWidth, tt.terminalWidth); got != tt.want {
				t.Fatalf("markdownWidth(%d, %d) = %d, want %d", tt.maxWidth, tt.terminalWidth, got, tt.want)
			}
		})
	}
}

func TestFormatMarkdownWrapsStyledLinkByVisibleWidth(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	input := "[one two three four five](https://example.com/docs)"
	if err := FormatMarkdownWithOptions([]byte(input), p, MarkdownOptions{MaxWidth: 12}); err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}

	output := string(p.Bytes())
	for _, line := range visibleMarkdownLines(output) {
		if width := runewidth.StringWidth(line); width > 12 {
			t.Errorf("styled line width = %d, want <= 12: %q", width, line)
		}
	}
	if got := strings.Count(output, "\x1b]8;;https://example.com/docs\x1b\\"); got < 2 {
		t.Errorf("wrapped link was not reopened across lines, got %d hyperlink starts: %q", got, output)
	}
}

func TestFormatMarkdownPreservesSpacesBeforeStyledInline(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "emphasis",
			input: "before *italic*",
			want:  "before italic\n",
		},
		{
			name:  "terminal link",
			input: "before [docs](https://example.com/docs)",
			want:  "before \x1b]8;;https://example.com/docs\x1b\\docs\x1b]8;;\x1b\\\n",
		},
		{
			name:  "code span",
			input: "before `code`",
			want:  "before code\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestTerminalPrinter(false)
			if err := FormatMarkdownWithOptions([]byte(tt.input), p, MarkdownOptions{MaxWidth: 80}); err != nil {
				t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
			}
			if got := string(p.Bytes()); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatMarkdownWrapsWideUnicodeByDisplayWidth(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	input := "世界 世界 世界 世界 世界"
	if err := FormatMarkdownWithOptions([]byte(input), p, MarkdownOptions{MaxWidth: 10}); err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}

	for _, line := range visibleMarkdownLines(string(p.Bytes())) {
		if width := runewidth.StringWidth(line); width > 10 {
			t.Errorf("Unicode line width = %d, want <= 10: %q", width, line)
		}
	}
}

func TestFormatMarkdownCountsTabsInDisplayWidth(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	input := "one\ttwo three four five six"
	if err := FormatMarkdownWithOptions([]byte(input), p, MarkdownOptions{MaxWidth: 12}); err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}

	for _, line := range visibleMarkdownLines(string(p.Bytes())) {
		if width := displayWidth(line, 0); width > 12 {
			t.Errorf("tabbed line width = %d, want <= 12: %q", width, line)
		}
	}
}

func TestFormatMarkdownWrapsListItemsUnderTheirMarker(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	input := "- one two three four five six seven eight"
	if err := FormatMarkdownWithOptions([]byte(input), p, MarkdownOptions{MaxWidth: 20}); err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}

	lines := visibleMarkdownLines(string(p.Bytes()))
	if len(lines) < 2 || !strings.HasPrefix(lines[1], "  ") {
		t.Fatalf("wrapped list continuation is not indented under its marker: %q", lines)
	}
	for _, line := range lines {
		if width := runewidth.StringWidth(line); width > 20 {
			t.Errorf("list line width = %d, want <= 20: %q", width, line)
		}
	}
}

func TestFormatMarkdownWideTableUsesVerticalTerminalLayout(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	input := "| Name | Description |\n| --- | --- |\n| Ada | A very long description that should not make the terminal table wider |"
	if err := FormatMarkdownWithOptions([]byte(input), p, MarkdownOptions{MaxWidth: 30}); err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}

	output := string(p.Bytes())
	if !strings.Contains(output, "--- Row 1 ---") {
		t.Fatalf("wide table did not use vertical layout: %q", output)
	}
	if !strings.Contains(output, "Name: Ada") {
		t.Fatalf("vertical table lost the label separator: %q", output)
	}
	for _, line := range visibleMarkdownLines(output) {
		if width := runewidth.StringWidth(line); width > 30 {
			t.Errorf("table line width = %d, want <= 30: %q", width, line)
		}
	}
}

func TestFormatMarkdownVerticalTableWrapsLongLabels(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	input := "| VeryLongColumnName | Value |\n| --- | --- |\n| x | y |"
	if err := FormatMarkdownWithOptions([]byte(input), p, MarkdownOptions{MaxWidth: 20}); err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}

	for _, line := range visibleMarkdownLines(string(p.Bytes())) {
		if width := runewidth.StringWidth(line); width > 20 {
			t.Errorf("table line width = %d, want <= 20: %q", width, line)
		}
	}
}

func TestFormatMarkdownVerticalTableKeepsLabelSeparatorWithinWidth(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	input := "| 12345678901234567890 | Value |\n| --- | --- |\n| x | y |"
	if err := FormatMarkdownWithOptions([]byte(input), p, MarkdownOptions{MaxWidth: 20}); err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}

	for _, line := range visibleMarkdownLines(string(p.Bytes())) {
		if width := runewidth.StringWidth(line); width > 20 {
			t.Errorf("table line width = %d, want <= 20: %q", width, line)
		}
	}
}

func TestFormatMarkdownWidthOptionDoesNotChangeNonTerminalOutput(t *testing.T) {
	p := core.TestPrinter(false)
	input := "one two three four five six"
	if err := FormatMarkdownWithOptions([]byte(input), p, MarkdownOptions{MaxWidth: 5}); err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}
	if got, want := string(p.Bytes()), input+"\n"; got != want {
		t.Fatalf("non-terminal output = %q, want %q", got, want)
	}
}

func visibleMarkdownLines(output string) []string {
	output = stripMarkdownHyperlinks(output)
	return strings.Split(strings.TrimSuffix(output, "\n"), "\n")
}

func stripMarkdownHyperlinks(output string) string {
	for {
		start := strings.Index(output, "\x1b]8;;")
		if start < 0 {
			return output
		}
		end := strings.Index(output[start:], "\x1b\\")
		if end < 0 {
			return output[:start]
		}
		output = output[:start] + output[start+end+2:]
	}
}

func TestFormatMarkdownTableUsesTerminalWidths(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	input := "| Name | Value |\n| --- | --- |\n| 世界 | ok |"
	if err := FormatMarkdown([]byte(input), p); err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(p.Bytes()), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("table output has %d lines, want 3: %q", len(lines), p.Bytes())
	}
	if runewidth.StringWidth(lines[0]) != runewidth.StringWidth(lines[2]) {
		t.Fatalf("table rows have different display widths: %q vs %q", lines[0], lines[2])
	}
}

func TestFormatMarkdownTableTerminalLink(t *testing.T) {
	input := "| Link |\n| --- |\n| [docs](https://example.com/docs) |"
	p := core.TestTerminalPrinter(false)
	if err := FormatMarkdown([]byte(input), p); err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	got := string(p.Bytes())
	if !strings.Contains(got, "\x1b]8;;https://example.com/docs\x1b\\docs\x1b]8;;\x1b\\") {
		t.Fatalf("table link omitted OSC 8 hyperlink: %q", got)
	}
	if strings.Contains(got, "[docs](https://example.com/docs)") {
		t.Fatalf("table link retained Markdown syntax: %q", got)
	}
}

func TestFormatMarkdownCodeBlockDelegation(t *testing.T) {
	// JSON code block should produce formatted JSON output (indented).
	input := "```json\n{\"a\":1}\n```"
	p := core.TestPrinter(false)
	err := FormatMarkdown([]byte(input), p)
	if err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	output := string(p.Bytes())
	// The JSON formatter should indent the output.
	if !strings.Contains(output, "  ") {
		t.Errorf("expected JSON delegation to produce indented output, got: %q", output)
	}
	if !strings.Contains(output, "\"a\"") {
		t.Errorf("expected output to contain key \"a\", got: %q", output)
	}
}

func TestFormatMarkdownDelegationKeepsPriorOutput(t *testing.T) {
	// fetch renders into a bounded printer whose writer discards flushed
	// data and then copies the buffered bytes. Article mode renders into
	// an unbounded printer. Delegating a fenced block must not flush or
	// discard the output that comes before it.
	printers := map[string]func() *core.Printer{
		"bounded":   func() *core.Printer { return core.TestPrinter(false).NewBoundedWriter(io.Discard, 1<<20, "test") },
		"unbounded": func() *core.Printer { return core.TestPrinter(false).NewWriter(io.Discard) },
	}
	blocks := map[string]string{
		"valid":   "{\n  \"a\": 1\n}",
		"invalid": `{"a":`,
	}
	bodies := map[string]string{"valid": `{"a":1}`, "invalid": `{"a":`}
	for printerName, newPrinter := range printers {
		for kind, body := range bodies {
			t.Run(printerName+"/"+kind, func(t *testing.T) {
				input := "# Title\n\nImportant paragraph.\n\n```json\n" + body + "\n```\n\nAfter.\n"
				p := newPrinter()
				if err := FormatMarkdown([]byte(input), p); err != nil {
					t.Fatalf("FormatMarkdown() error = %v", err)
				}
				got := string(p.Bytes())
				for _, want := range []string{"Title", "Important paragraph.", "```json", blocks[kind], "After."} {
					if !strings.Contains(got, want) {
						t.Errorf("output does not contain %q: %q", want, got)
					}
				}
			})
		}
	}
}

func TestFormatMarkdownDelegationKeepsColor(t *testing.T) {
	p := core.TestTerminalPrinter(true)
	if err := FormatMarkdown([]byte("text\n\n```json\n{\"a\":1}\n```\n"), p); err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	got := string(p.Bytes())
	if !strings.Contains(got, "\x1b[34m") {
		t.Fatalf("delegated block lost color: %q", got)
	}
}

func TestFormatMarkdownDelegationRespectsOutputLimit(t *testing.T) {
	// The delegated block must stop at the remaining output budget of the
	// destination printer. Here the formatted JSON does not fit, but the
	// raw block does, so the renderer falls back to the raw block.
	raw := "[" + strings.Repeat("1,", 299) + "1]"
	input := "intro\n\n```json\n" + raw + "\n```\n"
	p := core.TestPrinter(false).NewBoundedWriter(io.Discard, 1024, "test")
	if err := FormatMarkdown([]byte(input), p); err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	if err := p.Err(); err != nil {
		t.Fatalf("printer error = %v", err)
	}
	if got := string(p.Bytes()); !strings.Contains(got, raw) {
		t.Fatalf("output does not contain the raw block: %q", got)
	}
}

func TestPrinterNewBufferUsesRemainingBudget(t *testing.T) {
	p := core.TestPrinter(false).NewBoundedWriter(io.Discard, 10, "test")
	p.WriteString("123456")
	buffer := p.NewBuffer()
	if _, err := buffer.WriteString("12345"); err == nil {
		t.Fatal("buffer accepted more than the remaining budget")
	}
	if _, err := p.NewBuffer().WriteString("1234"); err != nil {
		t.Fatalf("buffer rejected the remaining budget: %v", err)
	}
}

func TestFormatMarkdownEmptyDelegatedCodeBlock(t *testing.T) {
	for _, lang := range []string{"yaml", "html", "css", "xml"} {
		t.Run(lang, func(t *testing.T) {
			input := "```" + lang + "\n\n```"
			p := core.TestPrinter(false)
			if err := FormatMarkdown([]byte(input), p); err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			want := "```" + lang + "\n```\n"
			if got := string(p.Bytes()); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestFormatMarkdownWindowsLineEndings(t *testing.T) {
	input := "# Hello\r\n\r\nworld\r\n"
	p := core.TestPrinter(false)
	err := FormatMarkdown([]byte(input), p)
	if err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	output := string(p.Bytes())
	if strings.Contains(output, "\r") {
		t.Errorf("output should not contain \\r, got: %q", output)
	}
	if !strings.Contains(output, "# Hello") {
		t.Errorf("output should contain '# Hello', got: %q", output)
	}
}

func TestFormatMarkdownMixedDocument(t *testing.T) {
	input := `# Title

Some **bold** and *italic* text.

- item 1
- item 2

1. ordered
2. list

> a blockquote

` + "```" + `
code block
` + "```" + `

---
`
	p := core.TestPrinter(false)
	err := FormatMarkdown([]byte(input), p)
	if err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	output := string(p.Bytes())
	for _, want := range []string{"# Title", "bold", "italic", "- item 1", "1. ordered", ">", "code block", "---"} {
		if !strings.Contains(output, want) {
			t.Errorf("output should contain %q, got: %q", want, output)
		}
	}
}

func TestFormatMarkdownEmptyInput(t *testing.T) {
	p := core.TestPrinter(false)
	err := FormatMarkdown([]byte(""), p)
	if err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	if len(p.Bytes()) != 0 {
		t.Errorf("expected empty output for empty input, got: %q", string(p.Bytes()))
	}
}

func TestFormatMarkdownImageInline(t *testing.T) {
	input := "See ![logo](http://example.com/logo.png) here"
	p := core.TestPrinter(false)
	err := FormatMarkdown([]byte(input), p)
	if err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	output := string(p.Bytes())
	if !strings.Contains(output, "logo") {
		t.Errorf("expected output to contain 'logo', got: %q", output)
	}
	if !strings.Contains(output, "http://example.com/logo.png") {
		t.Errorf("expected output to contain URL, got: %q", output)
	}
}

func TestFormatMarkdownRenderedImageSkipsMarkdownImage(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	err := FormatMarkdownWithOptions([]byte("Before ![logo](https://example.com/logo.png) after"), p, MarkdownOptions{
		RenderImage: func(destination string) bool {
			if destination != "https://example.com/logo.png" {
				t.Fatalf("image destination = %q", destination)
			}
			_, _ = p.WriteString("<image>\n")
			return true
		},
	})
	if err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}
	output := string(p.Bytes())
	if !strings.Contains(output, "<image>") || !strings.Contains(output, "Before") || !strings.Contains(output, "after") {
		t.Fatalf("rendered image output = %q", output)
	}
	if strings.Contains(output, "logo") || strings.Contains(output, "https://example.com/logo.png") {
		t.Fatalf("Markdown image fallback was rendered: %q", output)
	}
}

func TestFormatMarkdownTable(t *testing.T) {
	input := "| Name | Age |\n|------|-----|\n| Alice | 30 |\n| Bob | 25 |\n"
	p := core.TestPrinter(false)
	err := FormatMarkdown([]byte(input), p)
	if err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	output := string(p.Bytes())
	if !strings.Contains(output, "Alice") {
		t.Errorf("expected output to contain 'Alice', got: %q", output)
	}
	if !strings.Contains(output, "Bob") {
		t.Errorf("expected output to contain 'Bob', got: %q", output)
	}
	if !strings.Contains(output, "|") {
		t.Errorf("expected output to contain '|', got: %q", output)
	}
}

func TestFormatMarkdownMultiLineLink(t *testing.T) {
	// A link split across lines should still be parsed.
	input := "[click\nhere](http://example.com)"
	p := core.TestPrinter(false)
	err := FormatMarkdown([]byte(input), p)
	if err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	output := string(p.Bytes())
	if !strings.Contains(output, "http://example.com") {
		t.Errorf("expected output to contain URL, got: %q", output)
	}
}

func TestFormatMarkdownNestedBlockquote(t *testing.T) {
	input := "> > deeply nested"
	p := core.TestPrinter(false)
	err := FormatMarkdown([]byte(input), p)
	if err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	output := string(p.Bytes())
	if !strings.Contains(output, ">") {
		t.Errorf("expected output to contain blockquote markers, got: %q", output)
	}
	if !strings.Contains(output, "deeply nested") {
		t.Errorf("expected output to contain text, got: %q", output)
	}
}

func TestFormatMarkdownBlockSpacing(t *testing.T) {
	// Every block-level element should be separated by a blank line from the
	// following block when both are present.
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "list then paragraph",
			input: "- a\n- b\n\nparagraph\n",
			want:  "- a\n- b\n\nparagraph\n",
		},
		{
			name:  "thematic break then paragraph",
			input: "---\n\nparagraph\n",
			want:  "---\n\nparagraph\n",
		},
		{
			name:  "html block then paragraph",
			input: "<div>hi</div>\n\nparagraph\n",
			want:  "<div>hi</div>\n\nparagraph\n",
		},
		{
			name:  "table then paragraph",
			input: "| A |\n|---|\n| 1 |\n\nparagraph\n",
			want:  "| A   |\n|-----|\n| 1   |\n\nparagraph\n",
		},
		{
			name:  "blockquote then paragraph",
			input: "> quote\n\nparagraph\n",
			want:  "> quote\n\nparagraph\n",
		},
		{
			name:  "heading then paragraph",
			input: "# Title\n\nparagraph\n",
			want:  "# Title\n\nparagraph\n",
		},
		{
			name:  "fenced code then paragraph",
			input: "```\ncode\n```\n\nparagraph\n",
			want:  "```\ncode\n```\n\nparagraph\n",
		},
		{
			name:  "invalid json fence preserves prior output",
			input: "# Title\n\n```json\nnot json\n```\n\ntail\n",
			want:  "# Title\n\n```json\nnot json\n```\n\ntail\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			err := FormatMarkdown([]byte(tt.input), p)
			if err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExtractFrontMatter(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantFM   string // empty means nil
		wantRest string
	}{
		{
			name:     "simple",
			input:    "---\ntitle: Hello\n---\nbody\n",
			wantFM:   "---\ntitle: Hello\n---\n",
			wantRest: "body\n",
		},
		{
			name:     "no front matter",
			input:    "# Heading\n",
			wantFM:   "",
			wantRest: "# Heading\n",
		},
		{
			name:     "standalone dash rule",
			input:    "---\n",
			wantFM:   "",
			wantRest: "---\n",
		},
		{
			name:     "unclosed",
			input:    "---\ntitle: Hello\nbody\n",
			wantFM:   "",
			wantRest: "---\ntitle: Hello\nbody\n",
		},
		{
			name:     "empty front matter",
			input:    "---\n---\n",
			wantFM:   "---\n---\n",
			wantRest: "",
		},
		{
			name:     "front matter only",
			input:    "---\nkey: val\n---\n",
			wantFM:   "---\nkey: val\n---\n",
			wantRest: "",
		},
		{
			name:     "crlf",
			input:    "---\r\ntitle: Hi\r\n---\r\nbody\r\n",
			wantFM:   "---\r\ntitle: Hi\r\n---\r\n",
			wantRest: "body\r\n",
		},
		{
			name:     "leading space not front matter",
			input:    " ---\ntitle: x\n---\n",
			wantFM:   "",
			wantRest: " ---\ntitle: x\n---\n",
		},
		{
			name:     "complex yaml",
			input:    "---\ntags:\n  - go\n  - cli\ndate: 2024-01-01\n---\n# Post\n",
			wantFM:   "---\ntags:\n  - go\n  - cli\ndate: 2024-01-01\n---\n",
			wantRest: "# Post\n",
		},
		{
			name:     "closing without newline",
			input:    "---\nkey: val\n---",
			wantFM:   "---\nkey: val\n---",
			wantRest: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fm, rest := extractFrontMatter([]byte(tt.input))
			gotFM := string(fm)
			gotRest := string(rest)
			if tt.wantFM == "" {
				if fm != nil {
					t.Errorf("expected nil front matter, got %q", gotFM)
				}
			} else if gotFM != tt.wantFM {
				t.Errorf("front matter: got %q, want %q", gotFM, tt.wantFM)
			}
			if gotRest != tt.wantRest {
				t.Errorf("rest: got %q, want %q", gotRest, tt.wantRest)
			}
		})
	}
}

func TestFormatMarkdownFrontMatter(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "front matter with body",
			input: "---\ntitle: Hello\n---\n# Heading\n",
			want:  "---\ntitle: Hello\n---\n\n# Heading\n",
		},
		{
			name:  "front matter only",
			input: "---\nkey: value\n---\n",
			want:  "---\nkey: value\n---\n",
		},
		{
			name:  "empty front matter",
			input: "---\n---\nbody\n",
			want:  "---\n---\n\nbody\n",
		},
		{
			name:  "no front matter passthrough",
			input: "# Heading\n",
			want:  "# Heading\n",
		},
		{
			name:  "unclosed treated as markdown",
			input: "---\ntitle: Hello\n",
			want:  "---\n\ntitle: Hello\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			err := FormatMarkdown([]byte(tt.input), p)
			if err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			got := string(p.Bytes())
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatMarkdownFrontMatterColor(t *testing.T) {
	tests := []struct {
		name  string
		input string
		seqs  []string
	}{
		{
			name:  "dim delimiters and blue keys",
			input: "---\ntitle: Hello\n---\n",
			seqs:  []string{"\x1b[2m", "\x1b[34m"},
		},
		{
			name:  "front matter with heading body",
			input: "---\nkey: val\n---\n# Title\n",
			seqs:  []string{"\x1b[2m", "\x1b[34m", "\x1b[1m"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(true)
			err := FormatMarkdown([]byte(tt.input), p)
			if err != nil {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			output := string(p.Bytes())
			for _, seq := range tt.seqs {
				if !strings.Contains(output, seq) {
					t.Errorf("output should contain ANSI sequence %q, got: %q", seq, output)
				}
			}
		})
	}
}

func TestFormatMarkdownDeeplyNestedInputIsFast(t *testing.T) {
	// These inputs used to take time with the square of their depth.
	for name, input := range map[string]string{
		"bullets":  strings.Repeat("- ", 16000) + "x",
		"ordered":  strings.Repeat("1. ", 20000) + "x",
		"emphasis": strings.Repeat("*", 100000) + "x" + strings.Repeat("*", 100000),
	} {
		for _, color := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s color %t", name, color), func(t *testing.T) {
				p := core.TestPrinter(color).NewBoundedWriter(io.Discard, 1<<20, "test")
				start := time.Now()
				if err := FormatMarkdown([]byte(input), p); err != nil && !errors.Is(err, core.ErrLimitExceeded) {
					t.Fatalf("FormatMarkdown() error = %v", err)
				}
				if elapsed := time.Since(start); elapsed > 2*time.Second {
					t.Fatalf("FormatMarkdown() took %v", elapsed)
				}
			})
		}
	}
}

func TestFormatMarkdownCapsListIndentation(t *testing.T) {
	depth := maxMarkdownListIndentDepth + 10
	var input strings.Builder
	for i := range depth {
		fmt.Fprintf(&input, "%s- item %d\n", strings.Repeat("  ", i), i)
	}
	p := core.TestPrinter(false)
	if err := FormatMarkdown([]byte(input.String()), p); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(p.Bytes()), "\n"), "\n")
	if len(lines) != depth {
		t.Fatalf("got %d lines, want %d: %q", len(lines), depth, lines)
	}
	for i, line := range lines {
		want := strings.Repeat("  ", min(i, maxMarkdownListIndentDepth)) + fmt.Sprintf("- item %d", i)
		if line != want {
			t.Fatalf("line %d = %q, want %q", i, line, want)
		}
	}
}

func TestFormatMarkdownNumbersOrderedListItems(t *testing.T) {
	input := "3. a\n4. b\n   1. inner\n   2. inner\n5. c\n\n- x\n\n7. restart\n8. again\n"
	p := core.TestPrinter(false)
	if err := FormatMarkdown([]byte(input), p); err != nil {
		t.Fatal(err)
	}
	var numbered []string
	for line := range strings.SplitSeq(string(p.Bytes()), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && trimmed[0] >= '0' && trimmed[0] <= '9' {
			numbered = append(numbered, trimmed)
		}
	}
	want := []string{"3. a", "4. b", "1. inner", "2. inner", "5. c", "7. restart", "8. again"}
	if !slices.Equal(numbered, want) {
		t.Fatalf("numbered lines = %q, want %q", numbered, want)
	}
}

func TestFormatMarkdownStopsAtOutputLimit(t *testing.T) {
	var input strings.Builder
	for i := range 10000 {
		fmt.Fprintf(&input, "paragraph %d\n\n", i)
	}
	source := []byte(input.String())
	doc := parser.New().Parse(source)
	total := 0
	_ = ast.Walk(doc, func(ast.Node, bool) (ast.WalkStatus, error) {
		total++
		return ast.WalkContinue, nil
	})

	p := core.TestPrinter(false).NewBoundedWriter(io.Discard, 4096, "test")
	r := &mdRenderer{printer: p, source: source, renderedImages: make(map[*ast.Image]bool)}
	visited := 0
	err := ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		visited++
		return r.walk(n, entering)
	})
	if !errors.Is(err, core.ErrLimitExceeded) {
		t.Fatalf("walk error = %v, want the output limit", err)
	}
	// The walk stops soon after the limit instead of visiting every node.
	if visited*10 > total {
		t.Fatalf("visited %d of %d nodes after the output limit", visited, total)
	}
	if err := FormatMarkdown(source, core.TestPrinter(false).NewBoundedWriter(io.Discard, 4096, "test")); !errors.Is(err, core.ErrLimitExceeded) {
		t.Fatalf("FormatMarkdown() error = %v, want the output limit", err)
	}
}

// countMarkdownTableCells returns the number of table cells that goldmark
// creates for src.
func countMarkdownTableCells(src []byte) int {
	doc := parser.New(parser.WithExtensions(extension.NewTableParser())).Parse(src)
	cells := 0
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if _, ok := n.(*east.TableCell); ok && entering {
			cells++
		}
		return ast.WalkContinue, nil
	})
	return cells
}

func TestMarkdownTableCellsIsAnUpperBound(t *testing.T) {
	wide := strings.Repeat("|h", 8) + "|\n" + strings.Repeat("|-", 8) + "|\n"
	for _, input := range []string{
		"| a | b |\n|---|:-:|\n| 1 | 2 |\n| 3 | 4 |\n",
		"a | b\n--- | ---\n1 | 2\n\nafter\n",
		":--\nx\n",
		"> " + strings.ReplaceAll(wide, "\n", "\n> ") + "x\n> y\n",
		"- " + strings.ReplaceAll(wide, "\n", "\n  ") + "x\n",
		"1. " + strings.ReplaceAll(wide, "\n", "\n   ") + "x\n",
		// A delimiter row in a run that already had a small table.
		"a|b\n-|-\n# H\n" + wide + "x\ny\n",
		// A line of non-breaking spaces is not blank.
		wide + "x\n\u00a0\nx\n\u00a0\n",
		strings.ReplaceAll(wide+"x\ny\n", "\n", "\r\n"),
		"   " + wide + "x\n",
	} {
		real := countMarkdownTableCells([]byte(input))
		if estimate := markdownTableCells([]byte(input)); estimate < real {
			t.Errorf("markdownTableCells(%q) = %d, below the %d cells that goldmark creates", input, estimate, real)
		}
	}
}

func FuzzMarkdownTableCellsIsAnUpperBound(f *testing.F) {
	f.Add("| a | b |\n|---|---|\n| 1 | 2 |\n")
	f.Add("> |a|b|\n> |-|-|\n> x\n")
	f.Add("a|b\n-|-\n# H\n|a|b|c|\n|-|-|-|\nx\n")
	f.Add("|a|\n|-|\nx\n\u00a0\nx\n")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 4096 {
			return
		}
		real := countMarkdownTableCells([]byte(input))
		if estimate := markdownTableCells([]byte(input)); estimate < real {
			t.Fatalf("markdownTableCells(%q) = %d, below %d", input, estimate, real)
		}
	})
}

func TestFormatMarkdownTableBudget(t *testing.T) {
	// Under the budget, a table keeps its layout.
	p := core.TestPrinter(false)
	if err := FormatMarkdown([]byte("| a | b |\n|---|---|\n| 1 | 2 |\n"), p); err != nil {
		t.Fatal(err)
	}
	// The table layout pads the cells to the column width.
	if got := string(p.Bytes()); !strings.Contains(got, "| a   | b   |") {
		t.Fatalf("small table was not rendered as a table: %q", got)
	}
	// Over the budget, the document is parsed without tables.
	var b strings.Builder
	b.WriteString(strings.Repeat("|a", 2000) + "|\n")
	b.WriteString(strings.Repeat("|-", 2000) + "|\n")
	for b.Len() < 12*1024 {
		b.WriteString("|x|\n")
	}
	if markdownTableCells([]byte(b.String())) <= maxMarkdownTableCells {
		t.Fatal("wide table is within the budget")
	}
}

func TestFormatMarkdownWideTableIsFast(t *testing.T) {
	// Every short row is padded to the 2,000 header columns. A 12 KB body
	// used to take more than a second to parse.
	var b strings.Builder
	b.WriteString(strings.Repeat("|a", 2000) + "|\n")
	b.WriteString(strings.Repeat("|-", 2000) + "|\n")
	for b.Len() < 12*1024 {
		b.WriteString("|x|\n")
	}
	p := core.TestPrinter(false).NewBoundedWriter(io.Discard, 1<<20, "test")
	start := time.Now()
	if err := FormatMarkdown([]byte(b.String()), p); err != nil && !errors.Is(err, core.ErrLimitExceeded) {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("FormatMarkdown() took %v", elapsed)
	}
}

func TestFormatMarkdownTableKeepsBodyRows(t *testing.T) {
	input := "| a | b |\n|---|---|\n| 1 | 2 |\n| 3 | 4 |\n| 5 | 6 |\n"
	p := core.TestPrinter(false)
	if err := FormatMarkdown([]byte(input), p); err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	want := "| a   | b   |\n|-----|-----|\n| 1   | 2   |\n| 3   | 4   |\n| 5   | 6   |\n"
	if got := string(p.Bytes()); !strings.Contains(got, want) {
		t.Fatalf("output = %q, want it to contain %q", got, want)
	}
}

func TestFormatMarkdownVerticalTableKeepsBodyRows(t *testing.T) {
	p := core.TestTerminalPrinter(false)
	input := "| Name | Description |\n| --- | --- |\n| Ada | A long description that does not fit |\n| Bob | Another long description here |\n"
	if err := FormatMarkdownWithOptions([]byte(input), p, MarkdownOptions{MaxWidth: 30}); err != nil {
		t.Fatalf("FormatMarkdownWithOptions() error = %v", err)
	}
	output := string(p.Bytes())
	for _, want := range []string{"--- Row 1 ---", "Name: Ada", "--- Row 2 ---", "Name: Bob"} {
		if !strings.Contains(output, want) {
			t.Errorf("output does not contain %q: %q", want, output)
		}
	}
	if strings.Contains(output, "--- Row 3 ---") {
		t.Errorf("output has a third row: %q", output)
	}
}

func TestFormatMarkdownTableStopsAtOutputLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("| a | b |\n|---|---|\n")
	for range 2000 {
		b.WriteString("| xxxxxxxx | yyyyyyyy |\n")
	}
	for _, terminal := range []bool{false, true} {
		base := core.TestPrinter(false)
		options := MarkdownOptions{}
		if terminal {
			// A narrow width forces the vertical layout.
			base = core.TestTerminalPrinter(false)
			options.MaxWidth = 10
		}
		p := base.NewBoundedWriter(io.Discard, 4096, "test")
		err := FormatMarkdownWithOptions([]byte(b.String()), p, options)
		if !errors.Is(err, core.ErrLimitExceeded) {
			t.Fatalf("terminal=%t: FormatMarkdown() error = %v, want ErrLimitExceeded", terminal, err)
		}
		if n := len(p.Bytes()); n > 8192 {
			t.Fatalf("terminal=%t: rendering went on after the limit: %d bytes", terminal, n)
		}
	}
}

func TestFormatMarkdownTableRefusesLargeOutput(t *testing.T) {
	// One long header label is repeated for every row in the vertical
	// layout, and it pads every row in the grid layout.
	var b strings.Builder
	b.WriteString("| " + strings.Repeat("L", 20000) + " | b |\n|---|---|\n")
	for range 1000 {
		b.WriteString("| x | y |\n")
	}
	for _, terminal := range []bool{false, true} {
		p := core.TestPrinter(false)
		if terminal {
			p = core.TestTerminalPrinter(false)
		}
		err := FormatMarkdownWithOptions([]byte(b.String()), p, MarkdownOptions{MaxWidth: 80})
		if !errors.Is(err, core.ErrLimitExceeded) {
			t.Fatalf("terminal=%t: error = %v, want ErrLimitExceeded", terminal, err)
		}
		if n := len(p.Bytes()); n > 1<<20 {
			t.Fatalf("terminal=%t: output is %d bytes", terminal, n)
		}
	}
}

func TestFormatMarkdownTableCodeSpanCells(t *testing.T) {
	input := "| Name | Use |\n|---|---|\n| `AWS_ACCESS_KEY_ID` | key |\n| `X` | other |\n| `-k`, `a \\| b` | pipe |\n"
	p := core.TestPrinter(false)
	if err := FormatMarkdown([]byte(input), p); err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	want := "| Name              | Use   |\n|-------------------|-------|\n| AWS_ACCESS_KEY_ID | key   |\n| X                 | other |\n| -k, a | b         | pipe  |\n"
	if got := string(p.Bytes()); !strings.Contains(got, want) {
		t.Fatalf("output = %q, want it to contain %q", got, want)
	}
}

func TestFormatMarkdownLinksAreFast(t *testing.T) {
	// The time to parse these paragraphs used to grow with the square of their
	// length: 1 MiB of "[a]" lines took more than two minutes.
	const size = 512 << 10
	repeat := func(s string, size int) string { return strings.Repeat(s, size/len(s)) }
	for name, input := range map[string]string{
		"definitions":              repeat("[a]: b\n", size),
		"definitions in quote":     repeat("> [a]: b\n", size),
		"definitions after tabs":   "[a]: b\n" + repeat("\t[a]: b\n", size),
		"definitions after title":  "[a]: b '\n" + repeat("c\n", size/2) + "'\n" + repeat("[a]: b\n", size/2),
		"definition with no end":   "[a]: b '\n" + repeat("[a]: b\n", size),
		"shortcut references":      repeat("[a]\n", size),
		"shortcut images":          repeat("![a]\n", size),
		"full references":          repeat("[a][b]\n", size),
		"links with no end":        repeat("[a](\n", size),
		"nested labels":            repeat("[\n", size/8) + repeat("]\n", size/8),
		"nested labels in a quote": repeat("> [\n", size/8) + repeat("> ]\n", size/8),
	} {
		t.Run(name, func(t *testing.T) {
			p := core.TestPrinter(false).NewBoundedWriter(io.Discard, 4<<20, "test")
			start := time.Now()
			if err := FormatMarkdown([]byte(input), p); err != nil && !errors.Is(err, core.ErrLimitExceeded) {
				t.Fatalf("FormatMarkdown() error = %v", err)
			}
			if elapsed := time.Since(start); elapsed > 10*time.Second {
				t.Fatalf("FormatMarkdown() took %v", elapsed)
			}
		})
	}
}

func TestFormatMarkdownKeepsManyLinkDefinitions(t *testing.T) {
	// The definitions span more than one part. Titles are on their own lines,
	// so some parts would end between a destination and its title.
	const count = 2 * maxMarkdownDefinitionLines
	var input, want strings.Builder
	for _, i := range []int{0, 1, count / 2, count - 1} {
		fmt.Fprintf(&input, "[text][ref%d]\n\n", i)
		fmt.Fprintf(&want, "[text](https://example.com/%d)\n\n", i)
	}
	for i := range count {
		fmt.Fprintf(&input, "[ref%d]: https://example.com/%d\n  'title'\n", i, i)
	}
	input.WriteString("last [text][ref7] line\n")
	want.WriteString("last [text](https://example.com/7) line\n")

	p := core.TestPrinter(false)
	if err := FormatMarkdown([]byte(input.String()), p); err != nil {
		t.Fatalf("FormatMarkdown() error = %v", err)
	}
	if got := string(p.Bytes()); got != want.String() {
		t.Fatalf("FormatMarkdown() = %q, want %q", got, want.String())
	}
}
