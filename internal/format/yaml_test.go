package format

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestFormatYAML(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:    "empty input",
			input:   "",
			wantErr: false,
		},
		{
			name:    "null scalar",
			input:   "null\n",
			wantErr: false,
		},
		{
			name:    "boolean true",
			input:   "true\n",
			wantErr: false,
		},
		{
			name:    "boolean false",
			input:   "false\n",
			wantErr: false,
		},
		{
			name:    "integer",
			input:   "42\n",
			wantErr: false,
		},
		{
			name:    "float",
			input:   "3.14\n",
			wantErr: false,
		},
		{
			name:    "simple string",
			input:   "hello\n",
			wantErr: false,
		},
		{
			name:    "simple mapping",
			input:   "key: value\n",
			wantErr: false,
		},
		{
			name:    "nested mapping",
			input:   "parent:\n  child: value\n",
			wantErr: false,
		},
		{
			name:    "sequence",
			input:   "- one\n- two\n- three\n",
			wantErr: false,
		},
		{
			name:    "mapping with sequence",
			input:   "items:\n  - first\n  - second\n",
			wantErr: false,
		},
		{
			name:    "flow mapping",
			input:   "{a: 1, b: 2}\n",
			wantErr: false,
		},
		{
			name:    "flow sequence",
			input:   "[1, 2, 3]\n",
			wantErr: false,
		},
		{
			name:    "comment",
			input:   "# this is a comment\nkey: value\n",
			wantErr: false,
		},
		{
			name:    "inline comment",
			input:   "key: value # inline\n",
			wantErr: false,
		},
		{
			name:    "multi-document",
			input:   "---\na: 1\n---\nb: 2\n...\n",
			wantErr: false,
		},
		{
			name:    "anchor and alias",
			input:   "defaults: &defaults\n  color: red\nitem:\n  <<: *defaults\n",
			wantErr: false,
		},
		{
			name:    "tag",
			input:   "value: !!str 123\n",
			wantErr: false,
		},
		{
			name:    "block literal scalar",
			input:   "text: |\n  line one\n  line two\n",
			wantErr: false,
		},
		{
			name:    "block folded scalar",
			input:   "text: >\n  line one\n  line two\n",
			wantErr: false,
		},
		{
			name:    "unicode values",
			input:   "name: 日本語\n",
			wantErr: false,
		},
		{
			name:    "double quoted string",
			input:   "key: \"hello world\"\n",
			wantErr: false,
		},
		{
			name:    "single quoted string",
			input:   "key: 'hello world'\n",
			wantErr: false,
		},
		{
			name:    "complex nested",
			input:   "server:\n  host: localhost\n  port: 8080\n  features:\n    - auth\n    - logging\n",
			wantErr: false,
		},
		{
			name:    "merge key",
			input:   "base: &base\n  x: 1\nderived:\n  <<: *base\n  y: 2\n",
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.NewHandle(core.ColorOff).Stderr()
			err := FormatYAML([]byte(tt.input), p)
			if (err != nil) != tt.wantErr {
				t.Errorf("FormatYAML() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestFormatYAMLOutput(t *testing.T) {
	input := "name: John\nage: 30\nitems:\n  - one\n  - two\n"
	p := core.NewHandle(core.ColorOff).Stderr()
	err := FormatYAML([]byte(input), p)
	if err != nil {
		t.Fatalf("FormatYAML() error = %v", err)
	}

	output := string(p.Bytes())
	for _, want := range []string{"name", "John", "age", "30", "one", "two"} {
		if !strings.Contains(output, want) {
			t.Errorf("output should contain %q, got: %s", want, output)
		}
	}
}

func TestFormatYAMLPreservesStructure(t *testing.T) {
	inputs := []string{
		"key: value",
		"a: 1\nb: 2",
		"items:\n  - one\n  - two",
		"nested:\n  child:\n    value: hello",
	}

	for _, input := range inputs {
		p := core.NewHandle(core.ColorOff).Stderr()
		err := FormatYAML([]byte(input), p)
		if err != nil {
			t.Fatalf("FormatYAML(%q) error = %v", input, err)
		}

		output := string(p.Bytes())
		if output != input {
			t.Errorf("FormatYAML(%q) = %q, want original preserved", input, output)
		}
	}
}

func TestFormatYAMLKeepsSourceText(t *testing.T) {
	inputs := []string{
		"name: \"caf\\u00e9 au lait\"\nport: 80\n",
		"a: \"\\xe9\"\nb: \"\\U0001F600\"\nc: \"\\ud83d\\ude00\"\n",
		"a: \"\\\"\\\\\" # comment\n\"k\\u00e9y\": 1\n",
		"a: \"x\n  y\\\n  z\"\n",
		"a: 'it''s'\nb: 'x\n\n  y'\n",
		"\n\n# c\n\na: 1   \n\n",
		"a: |+\n  x\n   y\n\n\nb: >-\n  z\n",
		"a: |2 # c\n    x\n",
		"%YAML 1.2\n---\na: &x !!str 1\nb: *x\n<<: *x\n...\n",
		"- {x: 1, y: [1,2]}\n-   ~\n-\tb\n",
		"? a\n: b\n",
		"a: !Tag\n  - b\n",
		"a: !Tag",
		"\ufeffa: 1\n",
	}
	for _, input := range inputs {
		p := core.TestPrinter(false)
		if err := FormatYAML([]byte(input), p); err != nil {
			t.Errorf("FormatYAML(%q) error = %v", input, err)
		} else if got := string(p.Bytes()); got != input {
			t.Errorf("FormatYAML(%q) = %q, want the input", input, got)
		}
	}
}

// TestFormatYAMLNeverChangesText builds many inputs, also unusual and invalid
// ones. The formatter must return an error or the exact input.
func TestFormatYAMLNeverChangesText(t *testing.T) {
	parts := []string{
		"a", "b: 1", "- x", " ", "  ", "\n", "\n", "\"q\\u00e9\"", "'s'", "# c",
		"|", "|-", ">", "&x", "*x", "!t", "{a: 1}", "[1, 2]", ":", " : ", "é",
		"?", "---\n", "0x1F", "~", "@", "\"", "'", "\\", "\t",
	}
	rnd := rand.New(rand.NewPCG(1, 2))
	formatted := 0
	const total = 20_000
	for range total {
		var sb strings.Builder
		for range 2 + rnd.IntN(9) {
			sb.WriteString(parts[rnd.IntN(len(parts))])
		}
		input := sb.String()
		p := core.TestPrinter(false)
		if FormatYAML([]byte(input), p) != nil {
			continue
		}
		formatted++
		if got := string(p.Bytes()); got != input {
			t.Fatalf("FormatYAML(%q) = %q, want the input", input, got)
		}
	}
	if formatted < total/4 {
		t.Fatalf("only %d of %d inputs were formatted", formatted, total)
	}
}

func TestFormatYAMLControlCharacters(t *testing.T) {
	p := core.TestPrinter(false)
	if err := FormatYAML([]byte("a: 1\r\nb: \"x\x1b[31m\"\r\n"), p); err != nil {
		t.Fatal(err)
	}
	want := "a: 1\nb: \"x\\x1b[31m\"\n"
	if got := string(p.Bytes()); got != want {
		t.Fatalf("FormatYAML() = %q, want %q", got, want)
	}
}
