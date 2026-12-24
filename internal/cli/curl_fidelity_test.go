package cli

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ryanfowler/fetch/internal/multipart"
)

func TestFromCurlRemovedHeaders(t *testing.T) {
	tests := []struct {
		command string
		headers []string
		removed []string
	}{
		{`curl -H 'Accept:' https://example.com`, nil, []string{"Accept"}},
		{`curl -H 'Accept:' -H 'accept: q/z' https://example.com`, []string{"accept: q/z"}, nil},
		{`curl -H 'X-Empty;' https://example.com`, []string{"X-Empty: "}, nil},
		{`curl -A agent -H 'User-Agent:' https://example.com`, nil, []string{"User-Agent"}},
		{`curl -d a=1 -H 'Content-Type:' https://example.com`, nil, []string{"Content-Type"}},
	}
	for _, tt := range tests {
		app, err := Parse([]string{"--from-curl", tt.command})
		if err != nil {
			t.Fatalf("Parse(%q) error = %v", tt.command, err)
		}
		var headers []string
		for _, h := range app.Cfg.Headers {
			headers = append(headers, h.Key+": "+h.Val)
		}
		if !slices.Equal(headers, tt.headers) || !slices.Equal(app.RemoveHeaders, tt.removed) {
			t.Errorf("%s: headers = %q, removed = %q; want %q, %q", tt.command, headers, app.RemoveHeaders, tt.headers, tt.removed)
		}
		if app.ContentType != "" {
			t.Errorf("%s: ContentType = %q, want none", tt.command, app.ContentType)
		}
	}
}

func TestFromCurlAuthorizationHeaderReplacesCredentials(t *testing.T) {
	for _, command := range []string{
		`curl -u a:b -H 'Authorization: custom' https://example.com`,
		`curl --oauth2-bearer t -H 'authorization:' https://example.com`,
	} {
		app, err := Parse([]string{"--from-curl", command})
		if err != nil {
			t.Fatal(err)
		}
		if app.Basic != nil || app.Bearer != "" {
			t.Errorf("%s: Basic = %v, Bearer = %q, want none", command, app.Basic, app.Bearer)
		}
	}
}

func TestFromCurlFormFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	app, err := Parse([]string{"--from-curl",
		`curl -F 'a=<` + path + `;filename=ignored' -F 'b=@` + path + `;type=a/b' -F 'c=v;type=text/plain' -F 'd="@v"' https://example.com`})
	if err != nil {
		t.Fatal(err)
	}
	want := []multipart.Field{
		{Name: "a", Value: path, File: true},
		{Name: "b", Value: path, File: true, Filename: "in.txt", ContentType: "a/b"},
		{Name: "c", Value: "v", ContentType: "text/plain"},
		{Name: "d", Value: "@v"},
	}
	if !slices.Equal(app.Multipart, want) {
		t.Fatalf("Multipart = %+v, want %+v", app.Multipart, want)
	}

	if _, err := Parse([]string{"--from-curl", `curl -F 'a=<` + path + `.missing' https://example.com`}); err == nil {
		t.Fatal("Parse succeeded for a missing file")
	}
}
