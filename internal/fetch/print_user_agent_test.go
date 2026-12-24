package fetch

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestPrintRequestMetadataOmitsSuppressedUserAgent(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header["User-Agent"] = []string{""}
	req.Header["X-Empty"] = []string{""}
	p := core.TestPrinter(false)
	printRequestMetadata(p, req, core.HTTPDefault, core.VExtraVerbose)
	out := string(p.Bytes())
	if strings.Contains(out, "user-agent") || !strings.Contains(out, "x-empty: ") {
		t.Fatalf("request metadata = %q, want x-empty but no user-agent", out)
	}
}
