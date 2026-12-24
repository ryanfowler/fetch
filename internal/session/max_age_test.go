package session

import (
	"math"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestSessionJarLargeMaxAgeDoesNotOverflow(t *testing.T) {
	t.Setenv("FETCH_INTERNAL_SESSIONS_DIR", t.TempDir())
	u, err := url.Parse("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	for _, seconds := range []int64{int64(math.MaxInt64 / time.Second), 9999999999, math.MaxInt64} {
		// On a 32-bit platform, use the largest possible Max-Age.
		maxAge := int(min(seconds, math.MaxInt))
		sess, err := Load("large-max-age")
		if err != nil {
			t.Fatal(err)
		}
		jar := sess.Jar()
		cookie := &http.Cookie{Name: "a", Value: "1", MaxAge: maxAge}
		jar.SetCookies(u, []*http.Cookie{cookie})
		if cookie.MaxAge != maxAge {
			t.Fatalf("SetCookies changed the caller's cookie: Max-Age = %d, want %d", cookie.MaxAge, maxAge)
		}
		if got := jar.Cookies(u); len(got) != 1 {
			t.Fatalf("Max-Age=%d: cookies in this process = %v, want 1", maxAge, got)
		}
		if err := sess.Save(); err != nil {
			t.Fatal(err)
		}
		reloaded, err := Load("large-max-age")
		if err != nil {
			t.Fatal(err)
		}
		if got := reloaded.Jar().Cookies(u); len(got) != 1 {
			t.Fatalf("Max-Age=%d: cookies after reload = %v, want 1", maxAge, got)
		}
	}
}
