package session

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestSessionJarReloadKeepsUnescapedPaths(t *testing.T) {
	for _, path := range []string{"/100%", "/a b", "/a?b", "/a#b", "/a%2Fb"} {
		t.Run(path, func(t *testing.T) {
			t.Setenv("FETCH_INTERNAL_SESSIONS_DIR", t.TempDir())
			// Path holds the decoded path that cookiejar compares.
			u := &url.URL{Scheme: "http", Host: "example.com", Path: path + "/page"}
			other := &url.URL{Scheme: "http", Host: "example.com", Path: "/other"}
			sess, err := Load("path")
			if err != nil {
				t.Fatal(err)
			}
			jar := sess.Jar()
			jar.SetCookies(u, []*http.Cookie{{Name: "a", Value: "1", Path: path}})
			if err := sess.Save(); err != nil {
				t.Fatal(err)
			}
			reloaded, err := Load("path")
			if err != nil {
				t.Fatal(err)
			}
			for name, jar := range map[string]http.CookieJar{"this process": jar, "reload": reloaded.Jar()} {
				if got := jar.Cookies(u); len(got) != 1 {
					t.Errorf("%s: cookies for %q = %v, want 1", name, u.Path, got)
				}
				if got := jar.Cookies(other); len(got) != 0 {
					t.Errorf("%s: cookies for %q = %v, want none", name, other.Path, got)
				}
			}
		})
	}
}

func TestSessionJarReloadKeepsCookieOrder(t *testing.T) {
	t.Setenv("FETCH_INTERNAL_SESSIONS_DIR", t.TempDir())
	u, err := url.Parse("https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := Load("order")
	if err != nil {
		t.Fatal(err)
	}
	// Secure cookies and other cookies have different access URLs.
	names := []string{"d", "a", "c", "b", "f", "e"}
	jar := sess.Jar()
	for i, name := range names {
		jar.SetCookies(u, []*http.Cookie{{Name: name, Value: "1", Path: "/", Secure: i%2 == 0}})
	}
	for range 20 {
		got := sess.Jar().Cookies(u)
		if len(got) != len(names) {
			t.Fatalf("cookies = %v, want %v", got, names)
		}
		for i, c := range got {
			if c.Name != names[i] {
				t.Fatalf("cookies = %v, want order %v", got, names)
			}
		}
	}
}

func TestSessionSavesOtherCookiesWithInvalidRequestPath(t *testing.T) {
	t.Setenv("FETCH_INTERNAL_SESSIONS_DIR", t.TempDir())
	sess, err := Load("invalid-path")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse("http://example.com/%ff/set")
	if err != nil {
		t.Fatal(err)
	}
	jar := sess.Jar()
	jar.SetCookies(u, []*http.Cookie{
		{Name: "good", Value: "1", Path: "/"},
		{Name: "unsaved", Value: "2"},
	})
	if got := len(jar.Cookies(u)); got != 2 {
		t.Errorf("active cookies = %d, want 2", got)
	}
	if err := sess.Save(); err != nil {
		t.Fatal(err)
	}
	if diagnostics := sess.TakeDiagnostics(); len(diagnostics) != 1 || !strings.Contains(diagnostics[0], "unsaved") {
		t.Errorf("diagnostics = %q, want one for the unsaved cookie", diagnostics)
	}
	saved, err := Load("invalid-path")
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Cookies) != 1 || saved.Cookies[0].Name != "good" {
		t.Fatalf("saved cookies = %+v, want only good", saved.Cookies)
	}
}
