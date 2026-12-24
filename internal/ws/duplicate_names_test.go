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
		p := core.TestPrinter(false)
		if err := writeTextMessage([]byte(in), p, core.FormatOn); err != nil {
			t.Fatal(err)
		}
		if got := string(p.Bytes()); got != want {
			t.Errorf("message %q = %q, want %q", in, got, want)
		}
	}
}
