package session

import (
	"net/http"
	"net/url"
	"testing"
)

func TestSessionJarReloadKeepsCookieQuotes(t *testing.T) {
	t.Setenv("FETCH_INTERNAL_SESSIONS_DIR", t.TempDir())
	u, err := url.Parse("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{"Set-Cookie": {`quoted="xyz"`, `plain=xyz`}}
	want := `quoted="xyz"; plain=xyz`
	cookieHeader := func(jar http.CookieJar) string {
		req := &http.Request{Header: http.Header{}}
		for _, c := range jar.Cookies(u) {
			req.AddCookie(c)
		}
		return req.Header.Get("Cookie")
	}

	sess, err := Load("quoted")
	if err != nil {
		t.Fatal(err)
	}
	jar := sess.Jar()
	jar.SetCookies(u, (&http.Response{Header: header}).Cookies())
	if got := cookieHeader(jar); got != want {
		t.Fatalf("Cookie in this process = %q, want %q", got, want)
	}
	if err := sess.Save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load("quoted")
	if err != nil {
		t.Fatal(err)
	}
	if got := cookieHeader(reloaded.Jar()); got != want {
		t.Fatalf("Cookie after reload = %q, want %q", got, want)
	}
}
