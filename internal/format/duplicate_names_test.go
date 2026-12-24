package format

import (
	"strings"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestJSONFormattersKeepDuplicateNames(t *testing.T) {
	const doc = `{"a":1,"a":{"b":2,"b":3}}`
	tests := []struct {
		name   string
		format func(p *core.Printer) error
		want   string
	}{
		{
			name:   "NDJSON continues with later records",
			format: func(p *core.Printer) error { return FormatNDJSON(strings.NewReader(doc+"\n{\"c\":4}\n"), p) },
			want:   "{ \"a\": 1, \"a\": { \"b\": 2, \"b\": 3 } }\n{ \"c\": 4 }\n",
		},
		{
			name:   "JSON",
			format: func(p *core.Printer) error { return FormatJSON([]byte(`{"a":1,"a":2}`), p) },
			want:   "{\n  \"a\": 1,\n  \"a\": 2\n}\n",
		},
		{
			name:   "event stream",
			format: func(p *core.Printer) error { return FormatEventStream(strings.NewReader("data: "+doc+"\n\n"), p) },
			want:   "[message]\n{ \"a\": 1, \"a\": { \"b\": 2, \"b\": 3 } }\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := core.TestPrinter(false)
			if err := tt.format(p); err != nil {
				t.Fatal(err)
			}
			got := string(p.Bytes())
			if got != tt.want {
				t.Fatalf("output = %q, want %q", got, tt.want)
			}
		})
	}
}
