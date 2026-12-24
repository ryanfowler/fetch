package ws

import (
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestWriteTextMessageJSON(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":1,"a":2}`: "{ \"a\": 1, \"a\": 2 }\n",
		`{"a":1,`:       "{\"a\":1,\n", // Invalid JSON stays unchanged.
	} {
		im := &interactiveMode{cfg: Config{Format: core.FormatOn}}
		if got := im.formatMessage([]byte(in)) + "\n"; got != want {
			t.Errorf("interactive message %q = %q, want %q", in, got, want)
		}
		p := core.TestPrinter(false)
		if err := writeTextMessage([]byte(in), p, core.FormatOn); err != nil {
			t.Fatal(err)
		}
		if got := string(p.Bytes()); got != want {
			t.Errorf("message %q = %q, want %q", in, got, want)
		}
	}
}
