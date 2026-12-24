package integration_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
	"github.com/quic-go/quic-go/http3"
	"google.golang.org/protobuf/encoding/protowire"
	protoMarshal "google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

func TestMain(t *testing.T) {
	fetchPath := fetchExecutable(t)
	version := getFetchVersion(t, fetchPath)

	t.Run("help", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--help")
		assertExitCode(t, 0, res)
		assertBufEmpty(t, res.stderr)
		assertBufNotEmpty(t, res.stdout)
	})

	t.Run("no url", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath)
		assertExitCode(t, 1, res)
		assertBufEmpty(t, res.stdout)
		assertBufContains(t, res.stderr, "<URL> must be provided")
	})

	t.Run("too many args", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "url1", "url2")
		assertExitCode(t, 1, res)
		assertBufEmpty(t, res.stdout)
		assertBufContains(t, res.stderr, "unexpected argument")
	})

	t.Run("CLI-003 normalized dry-run requests", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "example.com:8080/path?debug=true", "--dry-run", "--timeout", "0", "--connect-timeout", "0")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "url: https://example.com:8080/path?debug=true")
		assertBufContains(t, res.stderr, "accept: application/json, */*;q=0.5")

		res = runFetch(t, fetchPath, "192.0.2.1", "--dry-run")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "url: http://192.0.2.1/")

		res = runFetch(t, fetchPath, "--article", "example.com", "--dry-run")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "url: https://example.com/")
		assertBufContains(t, res.stderr, "accept: text/html, application/xhtml+xml;q=0.9, text/markdown;q=0.8, */*;q=0.1")

		res = runFetch(t, fetchPath, "--json", "{}", "example.com", "--dry-run")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "POST / HTTP/1.1")
	})

	t.Run("schemeless plaintext hint uses the effective URL", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(http.ResponseWriter, *http.Request) {})
		defer server.Close()

		_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		host := "plaintext-hint.example.test"
		target := host + ":" + port + "/path?existing=one"
		res := runFetchOpts(t, fetchPath, fetchOpts{env: []string{
			"HTTP_PROXY=", "http_proxy=", "HTTPS_PROXY=", "https_proxy=", "ALL_PROXY=", "all_proxy=",
			"NO_PROXY=*", "no_proxy=*",
		}}, target, "--query", "added=two words", "--resolve", host+":"+port+":127.0.0.1")
		assertExitCode(t, 1, res)
		assertBufEmpty(t, res.stdout)
		assertBufContains(t, res.stderr, "If this is a plaintext service, use http://"+host+":"+port+"/path?existing=one&added=two%20words.")
	})

	t.Run("invalid flag", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--invalid")
		assertExitCode(t, 1, res)
		assertBufEmpty(t, res.stdout)
		assertBufContains(t, res.stderr, "unknown flag")
	})

	t.Run("conflicting flags", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--basic", "user:pass", "--bearer", "token")
		assertExitCode(t, 1, res)
		assertBufEmpty(t, res.stdout)
		assertBufContains(t, res.stderr, "cannot be used together")
	})

	t.Run("verbosity", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Custom-Header", "value")
			w.WriteHeader(200)
			io.WriteString(w, "hello")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL)
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "HTTP/1.1 200 OK")
		assertBufNotContains(t, res.stderr, "user-agent")
		assertBufNotContains(t, res.stderr, "x-custom-header")
		assertBufEquals(t, res.stdout, "hello")

		res = runFetch(t, fetchPath, server.URL, "-s")
		assertExitCode(t, 0, res)
		assertBufEmpty(t, res.stderr)
		assertBufEquals(t, res.stdout, "hello")

		res = runFetch(t, fetchPath, server.URL, "-v")
		assertExitCode(t, 0, res)
		assertBufNotContains(t, res.stderr, "user-agent")
		assertBufContains(t, res.stderr, "x-custom-header")
		assertBufEquals(t, res.stdout, "hello")

		res = runFetch(t, fetchPath, server.URL, "-vv")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "> GET / HTTP/1.1")
		assertBufContains(t, res.stderr, "> user-agent")
		assertBufContains(t, res.stderr, "< x-custom-header")
		assertBufContains(t, res.stderr, "< HTTP/1.1 200 OK")
		assertBufNotContains(t, res.stderr, "* ")
		assertBufEquals(t, res.stdout, "hello")

		res = runFetch(t, fetchPath, server.URL, "-vvv")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "> GET / HTTP/1.1")
		assertBufContains(t, res.stderr, "< HTTP/1.1 200 OK")
		assertBufContains(t, res.stderr, "* TCP:")
		assertBufContains(t, res.stderr, "* TTFB:")
	})

	t.Run("config color", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"ok":"yes"}`)
		})
		defer server.Close()

		path := filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(path, []byte("color = on\nformat = on\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		res := runFetch(t, fetchPath, "--config", path, server.URL)
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "\x1b[")
	})

	t.Run("config no-pager", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "body")
		})
		defer server.Close()

		// A pager that does not exist makes each use of the pager an error.
		env := []string{"PAGER=fetch-test-missing-pager"}
		for _, test := range []struct {
			config  string
			args    []string
			wantErr bool
		}{
			{config: "pager = on\n", wantErr: true},
			{config: "pager = on\n[127.0.0.1]\nno-pager = true\n"},
			{config: "pager = on\nno-pager = true\n"},
			{config: "no-pager = true\n[127.0.0.1]\npager = on\n", wantErr: true},
			{config: "no-pager = true\n", args: []string{"--pager", "on"}, wantErr: true},
			{config: "pager = on\n", args: []string{"--no-pager"}},
		} {
			path := filepath.Join(t.TempDir(), "config")
			if err := os.WriteFile(path, []byte(test.config), 0o600); err != nil {
				t.Fatal(err)
			}
			args := append([]string{"--config", path, server.URL}, test.args...)
			res := runFetchOpts(t, fetchPath, fetchOpts{env: env}, args...)
			if test.wantErr {
				assertExitCode(t, 1, res)
				assertBufContains(t, res.stderr, "unable to start pager")
				continue
			}
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "body")
			assertBufNotContains(t, res.stderr, "pager")
		}
	})

	t.Run("metadata commands use best-effort config", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(path, []byte("format = nope\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		res := runFetch(t, fetchPath, "--config", path, "--help")
		assertExitCode(t, 0, res)
		assertBufEmpty(t, res.stderr)
		assertBufContains(t, res.stdout, "Usage")

		res = runFetch(t, fetchPath, "--config", path, "--version")
		assertExitCode(t, 0, res)
		assertBufEmpty(t, res.stderr)
		assertBufContains(t, res.stdout, "fetch ")

		res = runFetch(t, fetchPath, "--config", path, "--buildinfo")
		assertExitCode(t, 0, res)
		assertBufEmpty(t, res.stderr)
		assertBufContains(t, res.stdout, `"fetch"`)

		path = filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(path, []byte("color = on\nformat = off\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		res = runFetch(t, fetchPath, "--config", path, "--help")
		assertExitCode(t, 0, res)
		assertBufEmpty(t, res.stderr)
		assertBufContains(t, res.stdout, "\x1b[")

		res = runFetch(t, fetchPath, "--config", path, "--buildinfo")
		assertExitCode(t, 0, res)
		assertBufEmpty(t, res.stderr)
		assertBufContains(t, res.stdout, `"fetch"`)
		assertBufNotContains(t, res.stdout, "\n")

		pagerCommand, failedPagerCommand := "cat", "false"
		if runtime.GOOS == "windows" {
			pagerCommand, failedPagerCommand = "more", "cmd /c exit 1"
		}
		res = runFetchOpts(t, fetchPath, fetchOpts{env: []string{"PAGER=" + pagerCommand}}, "--pager", "on", "-v", "--help")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "CLI Reference")
		assertBufEmpty(t, res.stderr)

		res = runFetchOpts(t, fetchPath, fetchOpts{env: []string{"PAGER=" + failedPagerCommand}}, "--pager", "on", "-v", "--help")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "pager exited unsuccessfully")
	})

	t.Run("stripped buildinfo", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--buildinfo")
		assertExitCode(t, 0, res)
		assertBufNotContains(t, res.stdout, `"target_os"`)
		assertBufNotContains(t, res.stdout, `"target_arch"`)
		assertBufContains(t, res.stdout, `"go"`)
	})

	t.Run("aws-sigv4 auth", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
				w.WriteHeader(400)
				return
			}
			date := r.Header.Get("X-Amz-Date")
			if date == "" {
				w.WriteHeader(400)
				return
			}
			amzSha := r.Header.Get("X-Amz-Content-Sha256")
			w.WriteHeader(200)
			io.WriteString(w, amzSha)
		})
		defer server.Close()

		awsEnv := []string{"AWS_ACCESS_KEY_ID=1234", "AWS_SECRET_ACCESS_KEY=5678"}

		// No request body.
		res := runFetchOpts(t, fetchPath, fetchOpts{env: awsEnv}, server.URL, "--aws-sigv4", "us-east-1/s3")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

		// Direct request body.
		res = runFetchOpts(t, fetchPath, fetchOpts{env: awsEnv}, server.URL, "--aws-sigv4=us-east-1/s3", "-d", "data")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7")

		// Body from file.
		temp := createTempFile(t, "data")
		defer os.Remove(temp)
		res = runFetchOpts(t, fetchPath, fetchOpts{env: awsEnv}, server.URL, "--aws-sigv4=us-east-1/s3", "-d", "@"+temp)
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7")

		// Body from stdin.
		res = runFetchOpts(t, fetchPath, fetchOpts{stdin: "data", env: awsEnv}, server.URL, "--aws-sigv4=us-east-1/s3", "-d", "@-")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "UNSIGNED-PAYLOAD")
	})

	t.Run("basic auth", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if auth == "" {
				w.WriteHeader(400)
				return
			}
			auth, ok := strings.CutPrefix(auth, "Basic ")
			if !ok {
				w.WriteHeader(400)
				return
			}
			raw, err := base64.StdEncoding.DecodeString(auth)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			user, pass, ok := strings.Cut(string(raw), ":")
			if !ok || user != "user" || pass != "pass" {
				w.WriteHeader(400)
				return
			}
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--basic", "user:pass")
		assertExitCode(t, 0, res)
	})

	t.Run("bearer auth", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if auth == "" {
				w.WriteHeader(400)
				return
			}
			auth, ok := strings.CutPrefix(auth, "Bearer ")
			if !ok {
				w.WriteHeader(400)
				return
			}
			if auth != "token" {
				w.WriteHeader(400)
				return
			}
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--bearer", "token")
		assertExitCode(t, 0, res)
	})

	t.Run("digest auth", func(t *testing.T) {
		t.Parallel()
		var challenged atomic.Bool
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if auth == "" {
				w.Header().Set("WWW-Authenticate", `Digest realm="test", nonce="abc123", qop="auth", algorithm="MD5"`)
				w.WriteHeader(http.StatusUnauthorized)
				challenged.Store(true)
				return
			}
			if !strings.HasPrefix(auth, "Digest ") {
				w.WriteHeader(400)
				return
			}
			// Parse the response from the client.
			params := parseDigestAuthParams(auth[len("Digest "):])
			if params["username"] != "user" || params["realm"] != "test" {
				w.WriteHeader(400)
				return
			}
			// Verify the response hash.
			ha1 := hashMD5("user:test:pass")
			ha2 := hashMD5(r.Method + ":" + params["uri"])
			var expected string
			if params["qop"] == "auth" {
				expected = hashMD5(ha1 + ":abc123:" + params["nc"] + ":" + params["cnonce"] + ":auth:" + ha2)
			} else {
				expected = hashMD5(ha1 + ":abc123:" + ha2)
			}
			if params["response"] != expected {
				w.WriteHeader(400)
				return
			}
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--digest", "user:pass")
		assertExitCode(t, 0, res)
		if !challenged.Load() {
			t.Fatal("server did not send digest challenge")
		}
	})

	t.Run("digest auth with body", func(t *testing.T) {
		t.Parallel()
		var challenged atomic.Bool
		var body atomic.Pointer[string]
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if auth == "" {
				w.Header().Set("WWW-Authenticate", `Digest realm="test", nonce="abc123", qop="auth", algorithm="MD5"`)
				w.WriteHeader(http.StatusUnauthorized)
				challenged.Store(true)
				return
			}
			if !strings.HasPrefix(auth, "Digest ") {
				w.WriteHeader(400)
				return
			}
			// Parse the response from the client.
			params := parseDigestAuthParams(auth[len("Digest "):])
			if params["username"] != "user" || params["realm"] != "test" {
				w.WriteHeader(400)
				return
			}
			// Verify the response hash.
			ha1 := hashMD5("user:test:pass")
			ha2 := hashMD5(r.Method + ":" + params["uri"])
			var expected string
			if params["qop"] == "auth" {
				expected = hashMD5(ha1 + ":abc123:" + params["nc"] + ":" + params["cnonce"] + ":auth:" + ha2)
			} else {
				expected = hashMD5(ha1 + ":abc123:" + ha2)
			}
			if params["response"] != expected {
				w.WriteHeader(400)
				return
			}
			var buf bytes.Buffer
			buf.ReadFrom(r.Body)
			s := buf.String()
			body.Store(&s)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--digest", "user:pass", "--data", "hello=world")
		assertExitCode(t, 0, res)
		if !challenged.Load() {
			t.Fatal("server did not send digest challenge")
		}
		gotBody := body.Load()
		if gotBody == nil || *gotBody != "hello=world" {
			t.Fatalf("unexpected body: %v", gotBody)
		}
	})

	t.Run("digest auth from curl", func(t *testing.T) {
		t.Parallel()
		var challenged atomic.Bool
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if auth == "" {
				w.Header().Set("WWW-Authenticate", `Digest realm="test", nonce="abc123", qop="auth", algorithm="MD5"`)
				w.WriteHeader(http.StatusUnauthorized)
				challenged.Store(true)
				return
			}
			if !strings.HasPrefix(auth, "Digest ") {
				w.WriteHeader(400)
				return
			}
			params := parseDigestAuthParams(auth[len("Digest "):])
			if params["username"] != "user" || params["realm"] != "test" {
				w.WriteHeader(400)
				return
			}
			ha1 := hashMD5("user:test:pass")
			ha2 := hashMD5(r.Method + ":" + params["uri"])
			var expected string
			if params["qop"] == "auth" {
				expected = hashMD5(ha1 + ":abc123:" + params["nc"] + ":" + params["cnonce"] + ":auth:" + ha2)
			} else {
				expected = hashMD5(ha1 + ":abc123:" + ha2)
			}
			if params["response"] != expected {
				w.WriteHeader(400)
				return
			}
		})
		defer server.Close()

		res := runFetch(t, fetchPath, "--from-curl", fmt.Sprintf("curl --digest -u user:pass %s", server.URL))
		assertExitCode(t, 0, res)
		if !challenged.Load() {
			t.Fatal("server did not send digest challenge")
		}
	})

	t.Run("data", func(t *testing.T) {
		t.Parallel()
		type requestData struct {
			body          string
			headers       http.Header
			contentLength int64
		}
		chReq := make(chan requestData, 1)
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			var buf bytes.Buffer
			buf.ReadFrom(r.Body)
			chReq <- requestData{
				body:          buf.String(),
				headers:       r.Header,
				contentLength: r.ContentLength,
			}
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--data", "hello")
		assertExitCode(t, 0, res)
		req := <-chReq
		if req.body != "hello" {
			t.Fatalf("unexpected body: %s", req.body)
		}

		res = runFetch(t, fetchPath, server.URL, "--json", `{"key":"val"}`)
		assertExitCode(t, 0, res)
		req = <-chReq
		if req.body != `{"key":"val"}` {
			t.Fatalf("unexpected body: %s", req.body)
		}
		if h := req.headers.Get("Content-Type"); h != "application/json" {
			t.Fatalf("unexpected content-type: %s", h)
		}

		res = runFetch(t, fetchPath, server.URL, "--xml", `<Tag></Tag>`)
		assertExitCode(t, 0, res)
		req = <-chReq
		if req.body != `<Tag></Tag>` {
			t.Fatalf("unexpected body: %s", req.body)
		}
		if h := req.headers.Get("Content-Type"); h != "application/xml" {
			t.Fatalf("unexpected content-type: %s", h)
		}

		const fileContent = "temp file data"
		tempFile := createTempFile(t, fileContent)
		defer os.Remove(tempFile)
		res = runFetch(t, fetchPath, server.URL, "--data", "@"+tempFile)
		assertExitCode(t, 0, res)
		req = <-chReq
		if req.body != "temp file data" {
			t.Fatalf("unexpected body: %s", req.body)
		}
		// Files should include content-length.
		if req.contentLength != int64(len(fileContent)) {
			t.Fatalf("unexpected content-length: %d", req.contentLength)
		}

	})

	t.Run("host header", func(t *testing.T) {
		t.Parallel()
		chHost := make(chan string, 1)
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			chHost <- r.Host
		})
		defer server.Close()

		res := runFetch(t, fetchPath, "-H", "Host: vhost.example", server.URL)
		assertExitCode(t, 0, res)
		if host := <-chHost; host != "vhost.example" {
			t.Fatalf("unexpected host: got %q, want %q", host, "vhost.example")
		}
	})

	t.Run("resolve connects to the selected IP and preserves the URL host", func(t *testing.T) {
		t.Parallel()
		chHost := make(chan string, 1)
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			chHost <- r.Host
			io.WriteString(w, "resolved")
		})
		defer server.Close()

		_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		host := "resolve.example.test"
		target := "http://" + host + ":" + port
		res := runFetchOpts(t, fetchPath, fetchOpts{env: []string{
			"HTTP_PROXY=", "http_proxy=", "HTTPS_PROXY=", "https_proxy=", "ALL_PROXY=", "all_proxy=",
			"NO_PROXY=*", "no_proxy=*",
		}}, target, "--resolve", host+":"+port+":127.0.0.1")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "resolved")
		if got := <-chHost; got != host+":"+port {
			t.Fatalf("request Host = %q, want %q", got, host+":"+port)
		}
	})

	t.Run("resolve preserves HTTPS Host and SNI", func(t *testing.T) {
		t.Parallel()
		info := make(chan [2]string, 1)
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sni := ""
			if r.TLS != nil {
				sni = r.TLS.ServerName
			}
			info <- [2]string{r.Host, sni}
			io.WriteString(w, "secure-resolved")
		}))
		defer server.Close()

		_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
		if err != nil {
			t.Fatal(err)
		}
		host := "tls-resolve.example.test"
		target := "https://" + host + ":" + port
		res := runFetchOpts(t, fetchPath, fetchOpts{env: []string{
			"HTTP_PROXY=", "http_proxy=", "HTTPS_PROXY=", "https_proxy=", "ALL_PROXY=", "all_proxy=",
			"NO_PROXY=*", "no_proxy=*",
		}}, target, "--insecure", "--resolve", host+":"+port+":127.0.0.1")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "secure-resolved")
		got := <-info
		wantHost := host + ":" + port
		if got[0] != wantHost || got[1] != host {
			t.Fatalf("request Host/SNI = %q/%q, want %q/%q", got[0], got[1], wantHost, host)
		}
	})

	t.Run("dns inspection skips IP literals", func(t *testing.T) {
		t.Parallel()
		for _, target := range []string{"http://127.0.0.1", "http://[2001:db8::1]"} {
			t.Run(target, func(t *testing.T) {
				res := runFetch(t, fetchPath, "--inspect-dns", target)
				assertExitCode(t, 0, res)
				assertBufEmpty(t, res.stderr)
				assertBufContains(t, res.stdout, "Status: IP literal — DNS not performed")
			})
		}
	})

	t.Run("dns inspection keeps structured results and diagnostics on separate streams", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			w.Header().Set("Content-Type", "application/dns-json")
			if r.URL.Path == "/partial" && r.URL.Query().Get("type") == "TXT" {
				io.WriteString(w, `{"Status":2}`)
				return
			}
			if r.URL.Query().Get("type") == "A" {
				io.WriteString(w, `{"Status":0,"Answer":[{"name":"example.test.","type":1,"TTL":60,"data":"192.0.2.10"}]}`)
				return
			}
			io.WriteString(w, `{"Status":0}`)
		})
		defer server.Close()

		opts := fetchOpts{env: []string{"FETCH_TEST_ALLOW_INSECURE_DNS=1"}}
		res := runFetchOpts(t, fetchPath, opts, "--inspect-dns", "--dns-server", server.URL+"/complete", "example.test")
		assertExitCode(t, 0, res)
		assertBufEmpty(t, res.stderr)
		for _, want := range []string{"Lookup\n", "Name: example.test", "Status: complete", "Records\n", "example.test. → 192.0.2.10"} {
			assertBufContains(t, res.stdout, want)
		}

		res = runFetchOpts(t, fetchPath, opts, "--inspect-dns", "--dns-server", server.URL+"/partial", "example.test")
		assertExitCode(t, 1, res)
		assertBufEmpty(t, res.stderr)
		for _, want := range []string{"Status: incomplete", "Failures\n", "TXT:", "example.test. → 192.0.2.10"} {
			assertBufContains(t, res.stdout, want)
		}

		res = runFetch(t, fetchPath, "--inspect-dns", "--timing", "127.0.0.1")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "Status: IP literal — DNS not performed")
		assertBufContains(t, res.stderr, "warning: --inspect-dns ignores: --timing")
	})

	t.Run("dns over https", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/dns-query" {
				io.WriteString(w, `{"Status":0,"Answer":[{"name":"localhost","type":1,"data":"127.0.0.1"}]}`)
				return
			}
			if r.URL.Path == "/dns-query-nxdomain" {
				io.WriteString(w, `{"Status":3}`)
				return
			}
			w.WriteHeader(204)
		})
		defer server.Close()

		_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
		if err != nil {
			t.Fatalf("unable to split host and port from server url: %s", err.Error())
		}
		urlStr := "http://localhost:" + port

		opts := fetchOpts{env: []string{"FETCH_TEST_ALLOW_INSECURE_DNS=1"}}
		res := runFetchOpts(t, fetchPath, opts, urlStr, "--dns-server", server.URL+"/dns-query")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "204 No Content")

		res = runFetchOpts(t, fetchPath, opts, urlStr, "--dns-server", server.URL+"/dns-query-nxdomain")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "no such host")
	})

	t.Run("form", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			var buf bytes.Buffer
			buf.ReadFrom(r.Body)
			q, _ := url.ParseQuery(buf.String())
			if len(q) != 2 {
				w.WriteHeader(400)
				return
			}
			if q.Get("key1") != "val1" {
				w.WriteHeader(400)
				return
			}
			if q.Get("key2") != "val2" {
				w.WriteHeader(400)
				return
			}
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "-f", "key1=val1", "-f", "key2=val2")
		assertExitCode(t, 0, res)
	})

	t.Run("http version", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--http", "1")
		assertExitCode(t, 0, res)

		res = runFetch(t, fetchPath, server.URL, "--http", "2")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "http2:")
	})

	t.Run("multipart", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil {
				w.WriteHeader(400)
				io.WriteString(w, "cannot parse media type: "+err.Error())
				return
			}
			if mediaType != "multipart/form-data" {
				w.WriteHeader(400)
				io.WriteString(w, "invalid media type: "+mediaType)
				return
			}

			form, err := multipart.NewReader(r.Body, params["boundary"]).ReadForm(1 << 24)
			if err != nil {
				w.WriteHeader(400)
				io.WriteString(w, "cannot read form: "+err.Error())
				return
			}

			if len(form.Value) != 1 || form.Value["key1"][0] != "val1" {
				w.WriteHeader(400)
				io.WriteString(w, fmt.Sprintf("invalid form values: %+v", form.Value))
				return
			}
			if len(form.File) != 1 {
				w.WriteHeader(400)
				io.WriteString(w, fmt.Sprintf("invalid form files: %+v", form.File))
				return
			}
			header := form.File["file1"][0]
			if ct := header.Header.Get("Content-Type"); ct != "image/jpeg" {
				w.WriteHeader(400)
				io.WriteString(w, fmt.Sprintf("invalid content-type: %q", ct))
				return
			}
			file, err := header.Open()
			if err != nil {
				w.WriteHeader(400)
				io.WriteString(w, "cannot open form file: "+err.Error())
				return
			}

			var buf bytes.Buffer
			buf.ReadFrom(file)
			if buf.String() != "\xFF\xD8\xFF" {
				w.WriteHeader(400)
				io.WriteString(w, "invalid file content: "+buf.String())
				return
			}
		})
		defer server.Close()

		tempFile := createTempFile(t, "\xFF\xD8\xFF") // JPEG signature.
		defer os.Remove(tempFile)
		res := runFetch(t, fetchPath, server.URL, "-F", "key1=val1", "-F", "file1=@"+tempFile)
		assertExitCode(t, 0, res)
	})

	t.Run("multipart 307 redirect", func(t *testing.T) {
		t.Parallel()
		var startHits, finalHits atomic.Int64
		var server *httptest.Server
		server = startServer(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/start":
				startHits.Add(1)
				http.Redirect(w, r, server.URL+"/final", http.StatusTemporaryRedirect)
			case "/final":
				finalHits.Add(1)
				if r.Method != http.MethodPost {
					w.WriteHeader(400)
					io.WriteString(w, "invalid method: "+r.Method)
					return
				}
				mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if err != nil {
					w.WriteHeader(400)
					io.WriteString(w, "cannot parse media type: "+err.Error())
					return
				}
				if mediaType != "multipart/form-data" {
					w.WriteHeader(400)
					io.WriteString(w, "invalid media type: "+mediaType)
					return
				}

				form, err := multipart.NewReader(r.Body, params["boundary"]).ReadForm(1 << 24)
				if err != nil {
					w.WriteHeader(400)
					io.WriteString(w, "cannot read form: "+err.Error())
					return
				}
				values := form.Value["key1"]
				if len(form.Value) != 1 || len(values) != 1 || values[0] != "val1" {
					w.WriteHeader(400)
					io.WriteString(w, fmt.Sprintf("invalid form values: %+v", form.Value))
					return
				}
				files := form.File["file1"]
				if len(form.File) != 1 || len(files) != 1 {
					w.WriteHeader(400)
					io.WriteString(w, fmt.Sprintf("invalid form files: %+v", form.File))
					return
				}
				header := files[0]
				if header.Filename != filepath.Base(header.Filename) {
					w.WriteHeader(400)
					io.WriteString(w, "multipart filename includes path: "+header.Filename)
					return
				}
				w.WriteHeader(200)
			default:
				w.WriteHeader(404)
			}
		})
		defer server.Close()

		tempFile := createTempFile(t, "redirected file")
		defer os.Remove(tempFile)
		res := runFetch(t, fetchPath, server.URL+"/start", "-m", "POST", "-F", "key1=val1", "-F", "file1=@"+tempFile)
		assertExitCode(t, 0, res)
		if got := startHits.Load(); got != 1 {
			t.Fatalf("start hits = %d, want 1", got)
		}
		if got := finalHits.Load(); got != 1 {
			t.Fatalf("final hits = %d, want 1", got)
		}
	})

	t.Run("output", func(t *testing.T) {
		t.Parallel()
		const data = "this is the data"
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			io.WriteString(w, data)
		})
		defer server.Close()

		dir, err := os.MkdirTemp("", "")
		if err != nil {
			t.Fatalf("unable to create temp dir: %s", err.Error())
		}
		defer os.RemoveAll(dir)

		// Test writing to an output file.
		path := filepath.Join(dir, "output")
		res := runFetch(t, fetchPath, server.URL, "-o", path)
		assertExitCode(t, 0, res)

		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("unable to read from output file: %s", err.Error())
		}
		if string(raw) != data {
			t.Fatalf("unexpected data in output file: %s", raw)
		}

		// Test writing to stdout.
		res = runFetch(t, fetchPath, server.URL, "-o", "-")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, data)
	})

	t.Run("output-current-dir", func(t *testing.T) {
		t.Parallel()
		const data = "this is the current dir data"
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			io.WriteString(w, data)
		})
		defer server.Close()

		dir := t.TempDir()

		urlStr := server.URL + "/dir/path_to_file.txt"
		res := runFetchOpts(t, fetchPath, fetchOpts{dir: dir}, urlStr, "-O")
		assertExitCode(t, 0, res)

		expPath := filepath.Join(dir, "path_to_file.txt")
		raw, err := os.ReadFile(expPath)
		if err != nil {
			t.Fatalf("unable to read from output file: %s", err.Error())
		}
		if string(raw) != data {
			t.Fatalf("unexpected data in output file: %s", raw)
		}
	})

	t.Run("remote-name ignores redirect target filename", func(t *testing.T) {
		t.Parallel()
		const data = "downloaded data"
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/dl/archive.txt" {
				http.Redirect(w, r, "/x/.bashrc", http.StatusFound)
				return
			}
			w.WriteHeader(200)
			io.WriteString(w, data)
		})
		defer server.Close()

		dir := t.TempDir()
		const original = "original dotfile"
		if err := os.WriteFile(filepath.Join(dir, ".bashrc"), []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
		res := runFetchOpts(t, fetchPath, fetchOpts{dir: dir}, server.URL+"/dl/archive.txt", "-O", "--clobber")
		assertExitCode(t, 0, res)

		raw, err := os.ReadFile(filepath.Join(dir, "archive.txt"))
		if err != nil {
			t.Fatalf("unable to read from output file: %s", err.Error())
		}
		if string(raw) != data {
			t.Fatalf("unexpected data in output file: %s", raw)
		}
		raw, err = os.ReadFile(filepath.Join(dir, ".bashrc"))
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != original {
			t.Fatalf("redirect target file was overwritten: %s", raw)
		}
	})

	t.Run("remote-name ignores content-disposition", func(t *testing.T) {
		t.Parallel()
		const data = "file content"
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Disposition", `attachment; filename="cd-filename.txt"`)
			w.WriteHeader(200)
			io.WriteString(w, data)
		})
		defer server.Close()

		dir := t.TempDir()

		// -O should use URL path, NOT Content-Disposition
		urlStr := server.URL + "/url-filename.txt"
		res := runFetchOpts(t, fetchPath, fetchOpts{dir: dir}, urlStr, "-O")
		assertExitCode(t, 0, res)

		// Verify URL-based filename was used
		expPath := filepath.Join(dir, "url-filename.txt")
		raw, err := os.ReadFile(expPath)
		if err != nil {
			t.Fatalf("unable to read from output file: %s", err.Error())
		}
		if string(raw) != data {
			t.Fatalf("unexpected data in output file: %s", raw)
		}

		// Verify Content-Disposition filename was NOT used
		cdPath := filepath.Join(dir, "cd-filename.txt")
		if _, err := os.Stat(cdPath); !os.IsNotExist(err) {
			t.Fatal("Content-Disposition filename should not exist when using -O without -J")
		}
	})

	t.Run("remote-header-name uses content-disposition", func(t *testing.T) {
		t.Parallel()
		const data = "file content"
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Disposition", `attachment; filename="cd-filename.txt"`)
			w.WriteHeader(200)
			io.WriteString(w, data)
		})
		defer server.Close()

		dir := t.TempDir()

		// -O -J should use Content-Disposition
		urlStr := server.URL + "/url-filename.txt"
		res := runFetchOpts(t, fetchPath, fetchOpts{dir: dir}, urlStr, "-O", "-J")
		assertExitCode(t, 0, res)

		// Verify Content-Disposition filename was used
		expPath := filepath.Join(dir, "cd-filename.txt")
		raw, err := os.ReadFile(expPath)
		if err != nil {
			t.Fatalf("unable to read from output file: %s", err.Error())
		}
		if string(raw) != data {
			t.Fatalf("unexpected data in output file: %s", raw)
		}
	})

	t.Run("remote-header-name requires remote-name", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "http://example.com", "-J")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "flag '--remote-header-name' requires '--remote-name'")
	})

	t.Run("file exists error", func(t *testing.T) {
		t.Parallel()
		const data = "file content"
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			io.WriteString(w, data)
		})
		defer server.Close()

		dir := t.TempDir()

		// Create existing file
		existingPath := filepath.Join(dir, "existing.txt")
		if err := os.WriteFile(existingPath, []byte("old content"), 0644); err != nil {
			t.Fatalf("unable to create existing file: %s", err.Error())
		}

		// Attempt to overwrite without --clobber should fail
		urlStr := server.URL + "/existing.txt"
		res := runFetchOpts(t, fetchPath, fetchOpts{dir: dir}, urlStr, "-O")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "already exists")
		assertBufContains(t, res.stderr, "--clobber")

		// Verify file was not modified
		raw, err := os.ReadFile(existingPath)
		if err != nil {
			t.Fatalf("unable to read from existing file: %s", err.Error())
		}
		if string(raw) != "old content" {
			t.Fatalf("existing file was modified: %s", raw)
		}
	})

	t.Run("direct output file exists error", func(t *testing.T) {
		t.Parallel()
		const data = "new content"
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			io.WriteString(w, data)
		})
		defer server.Close()

		dir := t.TempDir()

		existingPath := filepath.Join(dir, "existing.txt")
		if err := os.WriteFile(existingPath, []byte("old content"), 0644); err != nil {
			t.Fatalf("unable to create existing file: %s", err.Error())
		}

		res := runFetch(t, fetchPath, server.URL, "-o", existingPath)
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "already exists")
		assertBufContains(t, res.stderr, "--clobber")

		raw, err := os.ReadFile(existingPath)
		if err != nil {
			t.Fatalf("unable to read from existing file: %s", err.Error())
		}
		if string(raw) != "old content" {
			t.Fatalf("existing file was modified: %s", raw)
		}

		res = runFetch(t, fetchPath, server.URL, "-o", existingPath, "--clobber")
		assertExitCode(t, 0, res)

		raw, err = os.ReadFile(existingPath)
		if err != nil {
			t.Fatalf("unable to read from existing file: %s", err.Error())
		}
		if string(raw) != data {
			t.Fatalf("existing file was not overwritten: %s", raw)
		}
	})

	t.Run("clobber overwrites existing file", func(t *testing.T) {
		t.Parallel()
		const data = "new content"
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			io.WriteString(w, data)
		})
		defer server.Close()

		dir := t.TempDir()

		// Create existing file
		existingPath := filepath.Join(dir, "existing.txt")
		if err := os.WriteFile(existingPath, []byte("old content"), 0644); err != nil {
			t.Fatalf("unable to create existing file: %s", err.Error())
		}

		// Overwrite with --clobber should succeed
		urlStr := server.URL + "/existing.txt"
		res := runFetchOpts(t, fetchPath, fetchOpts{dir: dir}, urlStr, "-O", "--clobber")
		assertExitCode(t, 0, res)

		// Verify file was overwritten
		raw, err := os.ReadFile(existingPath)
		if err != nil {
			t.Fatalf("unable to read from existing file: %s", err.Error())
		}
		if string(raw) != data {
			t.Fatalf("existing file was not overwritten: %s", raw)
		}
	})

	t.Run("path traversal blocked in content-disposition", func(t *testing.T) {
		t.Parallel()
		const data = "file content"
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			// Attempt path traversal in Content-Disposition header
			w.Header().Set("Content-Disposition", `attachment; filename="../../../tmp/malicious.txt"`)
			w.WriteHeader(200)
			io.WriteString(w, data)
		})
		defer server.Close()

		dir := t.TempDir()

		// -O -J with path traversal in Content-Disposition should sanitize to base name
		urlStr := server.URL + "/fallback.txt"
		res := runFetchOpts(t, fetchPath, fetchOpts{dir: dir}, urlStr, "-O", "-J")
		assertExitCode(t, 0, res)

		// Verify sanitized filename was used (base name of the path)
		expPath := filepath.Join(dir, "malicious.txt")
		raw, err := os.ReadFile(expPath)
		if err != nil {
			t.Fatalf("unable to read from output file: %s", err.Error())
		}
		if string(raw) != data {
			t.Fatalf("unexpected data in output file: %s", raw)
		}

		// Verify path traversal did not work
		badPath := filepath.Join(dir, "..", "..", "..", "tmp", "malicious.txt")
		if _, err := os.Stat(badPath); !os.IsNotExist(err) {
			t.Fatal("path traversal should have been blocked")
		}
	})

	t.Run("timeout", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Second):
			}
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "-t", "0.0000001")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "request timed out after 100ns")
	})

	t.Run("timeout while consuming compressed response", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			flusher, ok := w.(http.Flusher)
			if !ok {
				t.Errorf("response writer does not support flushing")
				return
			}
			gzipWriter := gzip.NewWriter(w)
			if _, err := gzipWriter.Write([]byte("prefix")); err != nil {
				if r.Context().Err() == nil {
					t.Errorf("write compressed prefix: %v", err)
				}
				return
			}
			if err := gzipWriter.Flush(); err != nil {
				if r.Context().Err() == nil {
					t.Errorf("flush compressed prefix: %v", err)
				}
				return
			}
			flusher.Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
			_ = gzipWriter.Close()
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--compress", "gzip", "--timeout", "0.25", "--format", "off")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "timed out")
	})

	t.Run("connect timeout", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--connect-timeout", "5")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
	})

	t.Run("connect timeout excludes response wait before a redirect", func(t *testing.T) {
		t.Parallel()
		target := startServer(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "ok")
		})
		defer target.Close()
		// The first response takes longer than the connect timeout. The
		// redirect needs a new connection to another server.
		slow := startServer(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(1200 * time.Millisecond):
			}
			http.Redirect(w, r, target.URL, http.StatusFound)
		})
		defer slow.Close()

		res := runFetch(t, fetchPath, slow.URL, "--connect-timeout", "1")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
	})

	t.Run("connect timeout invalid", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "http://localhost", "--connect-timeout", "-1")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "connect-timeout")
	})

	t.Run("unix socket", func(t *testing.T) {
		t.Parallel()
		// Verify help output.
		res := runFetch(t, fetchPath, "--help")
		assertExitCode(t, 0, res)
		if runtime.GOOS == "windows" {
			assertBufNotContains(t, res.stdout, "unix")
		} else {
			assertBufContains(t, res.stdout, "unix")
		}

		if runtime.GOOS == "windows" {
			t.Skip("unix sockets not supported")
		}

		sockDir, err := os.MkdirTemp("/tmp", "fetch-sock-*")
		if err != nil {
			sockDir = t.TempDir()
		} else {
			t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		}
		sock := filepath.Join(sockDir, "s.sock")

		server, err := startUnixServer(sock, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			io.WriteString(w, "hello")
		})
		if err != nil {
			t.Fatalf("unable to start unix server: %s", err.Error())
		}
		defer server.Close()

		res = runFetch(t, fetchPath, "--unix", sock, "http://unix/")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "hello")
	})

	t.Run("ignore status", func(t *testing.T) {
		t.Parallel()
		var statusCode atomic.Int64
		statusCode.Store(200)
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(int(statusCode.Load()))
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL)
		assertExitCode(t, 0, res)

		statusCode.Store(400)
		res = runFetch(t, fetchPath, server.URL)
		assertExitCode(t, 4, res)
		res = runFetch(t, fetchPath, server.URL, "--ignore-status")
		assertExitCode(t, 0, res)

		statusCode.Store(500)
		res = runFetch(t, fetchPath, server.URL)
		assertExitCode(t, 5, res)
		res = runFetch(t, fetchPath, server.URL, "--ignore-status")
		assertExitCode(t, 0, res)

		statusCode.Store(999)
		res = runFetch(t, fetchPath, server.URL)
		assertExitCode(t, 6, res)
		res = runFetch(t, fetchPath, server.URL, "--ignore-status")
		assertExitCode(t, 0, res)
	})

	t.Run("range request", func(t *testing.T) {
		t.Parallel()
		var expectedRange atomic.Pointer[string]
		expectedRange.Store(new(""))
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			exp := expectedRange.Load()
			if r.Header.Get("Range") != *exp {
				w.WriteHeader(400)
				return
			}
		})
		defer server.Close()

		// Invalid range header.
		res := runFetch(t, fetchPath, server.URL, "--range", "bad")
		assertExitCode(t, 1, res)

		// No range header.
		res = runFetch(t, fetchPath, server.URL)
		assertExitCode(t, 0, res)

		// Range header with no start.
		expectedRange.Store(new("bytes=-1023"))
		res = runFetch(t, fetchPath, server.URL, "--range", "-1023")
		assertExitCode(t, 0, res)

		// Range header with no end.
		expectedRange.Store(new("bytes=1023-"))
		res = runFetch(t, fetchPath, server.URL, "--range", "1023-")
		assertExitCode(t, 0, res)

		// Range header with start and end.
		expectedRange.Store(new("bytes=0-1023"))
		res = runFetch(t, fetchPath, server.URL, "--range", "0-1023")
		assertExitCode(t, 0, res)

		// Multiple ranges.
		expectedRange.Store(new("bytes=0-1023, 2047-3070"))
		res = runFetch(t, fetchPath, server.URL, "-r", "0-1023", "-r", "2047-3070")
		assertExitCode(t, 0, res)
	})

	t.Run("redirects", func(t *testing.T) {
		t.Parallel()
		var empty string
		var urlStr atomic.Pointer[string]
		urlStr.Store(&empty)

		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if count.Add(-1) < 0 {
				w.WriteHeader(200)
				return
			}

			w.Header().Set("Location", *urlStr.Load())
			w.WriteHeader(301)
		})
		defer server.Close()
		urlStr.Store(&server.URL)

		// Success with no redirects.
		res := runFetch(t, fetchPath, server.URL, "--redirects", "0")
		assertExitCode(t, 0, res)

		// Returns 301 with no redirects.
		count.Store(1)
		res = runFetch(t, fetchPath, server.URL, "--redirects", "0")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "301 Moved Permanently")

		// Returns 200 with redirects.
		count.Store(5)
		res = runFetch(t, fetchPath, server.URL)
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "200 OK")

		// Returns an error when max redirects exceeded.
		count.Store(2)
		res = runFetch(t, fetchPath, server.URL, "--redirects", "1")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "exceeded maximum number of redirects")

		// Redirect at -vv shows prefixed request/response for each hop.
		count.Store(1)
		res = runFetch(t, fetchPath, server.URL, "-vv")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "> GET / HTTP/1.1")
		assertBufContains(t, res.stderr, "< HTTP/1.1 301 Moved Permanently")
		assertBufContains(t, res.stderr, "< HTTP/1.1 200 OK")
	})

	t.Run("server sent events", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			const data = ":comment\n\ndata:{\"key\":\"val\"}\n\nevent:ev1\ndata: this is my data\n\n"
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			io.WriteString(w, data)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--format", "on")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "[message]\n{ \"key\": \"val\" }\n\n[ev1]\nthis is my data\n")
	})

	t.Run("compressed SSE retry", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		firstClosed := make(chan struct{})
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if requests.Add(1) == 1 {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Content-Encoding", "gzip")
				gw := gzip.NewWriter(w)
				_, _ = gw.Write([]byte("data: {\"attempt\":1}\n\n"))
				_ = gw.Flush()
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-time.After(10 * time.Second):
					t.Error("compressed SSE response was not closed after the bounded drain")
				}
				close(firstClosed)
				return
			}
			if got := r.Header.Get("Accept-Encoding"); got != "" {
				t.Errorf("retry Accept-Encoding = %q, want empty", got)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"attempt\":2}\n\n")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--format", "on")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "[message]\n{ \"attempt\": 2 }\n")
		if requests.Load() != 2 {
			t.Fatalf("requests = %d, want 2", requests.Load())
		}
		select {
		case <-firstClosed:
		case <-time.After(10 * time.Second):
			t.Fatal("first compressed SSE response remained open")
		}
	})

	t.Run("unsafe compressed SSE is not replayed", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Content-Encoding", "gzip")
			gw := gzip.NewWriter(w)
			_, _ = gw.Write([]byte("data: {\"attempt\":1}\n\n"))
			_ = gw.Close()
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--format", "on", "--data", "payload")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "[message]\n{ \"attempt\": 1 }\n")
		assertBufContains(t, res.stderr, "not retried")
		if requests.Load() != 1 {
			t.Fatalf("requests = %d, want 1", requests.Load())
		}
	})

	t.Run("gzip compression", func(t *testing.T) {
		t.Parallel()
		const data = "this is the test data"

		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("no-encode") == "1" {
				w.Write([]byte(data))
				return
			}
			if encoding := r.Header.Get("Accept-Encoding"); encoding != "gzip, br, zstd" {
				t.Errorf("Accept-Encoding = %q, want gzip, br, zstd", encoding)
				w.Write([]byte(data))
				return
			}

			if r.URL.Path == "/chunked" {
				w.Header().Set("Content-Encoding", "aws-chunked, gzip")
			} else {
				w.Header().Set("Content-Encoding", "gzip")
			}

			gw := gzip.NewWriter(w)
			gw.Write([]byte(data))
			gw.Close()
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "-v")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, data)
		assertBufContains(t, res.stderr, "gzip")

		res = runFetch(t, fetchPath, server.URL+"/chunked", "-v")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, data)
		assertBufContains(t, res.stderr, "aws-chunked, gzip")

		res = runFetch(t, fetchPath, server.URL+"?no-encode=1", "-v", "--no-encode")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, data)
		assertBufNotContains(t, res.stderr, "gzip")
	})

	t.Run("brotli compression", func(t *testing.T) {
		t.Parallel()
		const data = "this is the test data"
		// Use a fixed Brotli stream for the integration server response.
		const encoded = "\x0b\x0a\x80this is the test data\x03"

		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("no-encode") == "1" {
				w.Write([]byte(data))
				return
			}
			if encoding := r.Header.Get("Accept-Encoding"); encoding != "gzip, br, zstd" {
				t.Errorf("Accept-Encoding = %q, want gzip, br, zstd", encoding)
				w.Write([]byte(data))
				return
			}

			if r.URL.Path == "/chunked" {
				w.Header().Set("Content-Encoding", "aws-chunked, br")
			} else {
				w.Header().Set("Content-Encoding", "br")
			}
			w.Write([]byte(encoded))
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "-v")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, data)
		assertBufContains(t, res.stderr, "br")

		res = runFetch(t, fetchPath, server.URL+"/chunked", "-v")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, data)
		assertBufContains(t, res.stderr, "aws-chunked, br")

		res = runFetch(t, fetchPath, server.URL+"?no-encode=1", "-v", "--no-encode")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, data)
		assertBufNotContains(t, res.stderr, "br")
	})

	t.Run("zstd compression", func(t *testing.T) {
		t.Parallel()
		const data = "this is the test data"

		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("no-encode") == "1" {
				w.Write([]byte(data))
				return
			}
			if encoding := r.Header.Get("Accept-Encoding"); encoding != "gzip, br, zstd" {
				t.Errorf("Accept-Encoding = %q, want gzip, br, zstd", encoding)
				w.Write([]byte(data))
				return
			}

			if r.URL.Path == "/chunked" {
				w.Header().Set("Content-Encoding", "aws-chunked, zstd")
			} else {
				w.Header().Set("Content-Encoding", "zstd")
			}

			zw, err := zstd.NewWriter(w)
			if err != nil {
				panic(err)
			}
			defer zw.Close()
			zw.Write([]byte(data))
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "-v")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, data)
		assertBufContains(t, res.stderr, "zstd")

		res = runFetch(t, fetchPath, server.URL+"/chunked", "-v")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, data)
		assertBufContains(t, res.stderr, "aws-chunked, zstd")

		res = runFetch(t, fetchPath, server.URL+"?no-encode=1", "-v", "--no-encode")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, data)
		assertBufNotContains(t, res.stderr, "zstd")
	})

	t.Run("zstd compression over HTTP/3", func(t *testing.T) {
		t.Parallel()
		target := startHTTP3Server(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "zstd")
			zw, err := zstd.NewWriter(w)
			if err != nil {
				panic(err)
			}
			defer zw.Close()
			_, _ = io.WriteString(zw, `{"a":1}`)
		})
		for format, want := range map[string]string{"on": "{\n  \"a\": 1\n}\n", "off": `{"a":1}`} {
			// The original failure was a race between the end of the body and
			// its cancellation, so run each case several times.
			for range 5 {
				res := runFetch(t, fetchPath, target, "--http", "3", "--insecure", "--format", format)
				assertExitCode(t, 0, res)
				assertBufEquals(t, res.stdout, want)
			}
		}
	})

	t.Run("selected compression modes and output files", func(t *testing.T) {
		t.Parallel()
		const data = "this is the test data"
		const brData = "\x0b\x0a\x80this is the test data\x03"

		var gzipData bytes.Buffer
		gzipWriter := gzip.NewWriter(&gzipData)
		if _, err := gzipWriter.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
		if err := gzipWriter.Close(); err != nil {
			t.Fatal(err)
		}
		gzipBytes := append([]byte(nil), gzipData.Bytes()...)

		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			var encoded []byte
			switch r.URL.Path {
			case "/gzip":
				if got := r.Header.Get("Accept-Encoding"); got != "gzip" {
					t.Errorf("gzip Accept-Encoding = %q, want gzip", got)
				}
				encoded = gzipBytes
				w.Header().Set("Content-Encoding", "gzip")
			case "/br":
				if got := r.Header.Get("Accept-Encoding"); got != "br" {
					t.Errorf("br Accept-Encoding = %q, want br", got)
				}
				encoded = []byte(brData)
				w.Header().Set("Content-Encoding", "br")
			case "/zstd":
				if got := r.Header.Get("Accept-Encoding"); got != "zstd" {
					t.Errorf("zstd Accept-Encoding = %q, want zstd", got)
				}
				var zstdData bytes.Buffer
				zstdWriter, err := zstd.NewWriter(&zstdData)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := zstdWriter.Write([]byte(data)); err != nil {
					t.Fatal(err)
				}
				if err := zstdWriter.Close(); err != nil {
					t.Fatal(err)
				}
				encoded = zstdData.Bytes()
				w.Header().Set("Content-Encoding", "zstd")
			default:
				encoded = gzipBytes
				w.Header().Set("Content-Encoding", "gzip")
			}
			_, _ = w.Write(encoded)
		})
		defer server.Close()

		for _, mode := range []string{"gzip", "br", "zstd"} {
			res := runFetch(t, fetchPath, server.URL+"/"+mode, "--compress", mode, "--format", "off")
			assertExitCode(t, 0, res)
			assertBufEquals(t, res.stdout, data)
		}

		outputPath := filepath.Join(t.TempDir(), "decoded-output")
		res := runFetch(t, fetchPath, server.URL+"/gzip", "--compress", "gzip", "--output", outputPath)
		assertExitCode(t, 0, res)
		decoded, err := os.ReadFile(outputPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(decoded) != data {
			t.Fatalf("decoded output = %q, want %q", decoded, data)
		}

		rawPath := filepath.Join(t.TempDir(), "raw-output")
		res = runFetch(t, fetchPath, server.URL+"/raw", "--compress", "off", "--output", rawPath)
		assertExitCode(t, 0, res)
		raw, err := os.ReadFile(rawPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, gzipBytes) {
			t.Fatal("compress off output was not byte exact")
		}
	})

	t.Run("protobuf response formatting", func(t *testing.T) {
		t.Parallel()
		// Build a simple protobuf message: field 1 = 123 (varint), field 2 = "hello" (string)
		var protoData []byte
		protoData = protowire.AppendTag(protoData, 1, protowire.VarintType)
		protoData = protowire.AppendVarint(protoData, 123)
		protoData = protowire.AppendTag(protoData, 2, protowire.BytesType)
		protoData = protowire.AppendString(protoData, "hello")

		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/protobuf")
			w.WriteHeader(200)
			w.Write(protoData)
		})
		defer server.Close()

		// Without formatting, output is the raw protobuf.
		res := runFetch(t, fetchPath, server.URL, "--format", "off")
		assertExitCode(t, 0, res)
		if !bytes.Equal(res.stdout.Bytes(), protoData) {
			t.Fatalf("expected raw protobuf data")
		}

		// With formatting, protobuf is parsed and displayed.
		res = runFetch(t, fetchPath, server.URL, "--format", "on")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "1:")
		assertBufContains(t, res.stdout, "123")
		assertBufContains(t, res.stdout, "2:")
		assertBufContains(t, res.stdout, "hello")
	})

	t.Run("connect rpc error response", func(t *testing.T) {
		t.Parallel()
		// Simulate a Connect RPC error response.
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(404)
			io.WriteString(w, `{"code":"not_found","message":"resource not found"}`)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--format", "on")
		assertExitCode(t, 4, res) // 4xx status code
		assertBufContains(t, res.stdout, "not_found")
		assertBufContains(t, res.stdout, "resource not found")
	})

	t.Run("grpc response unframing", func(t *testing.T) {
		t.Parallel()
		// Build a gRPC-framed protobuf response.
		var protoData []byte
		protoData = protowire.AppendTag(protoData, 1, protowire.VarintType)
		protoData = protowire.AppendVarint(protoData, 42)
		protoData = protowire.AppendTag(protoData, 2, protowire.BytesType)
		protoData = protowire.AppendString(protoData, "grpc test")

		// gRPC framing: [compressed:1][length:4][data]
		framedData := make([]byte, 5+len(protoData))
		framedData[0] = 0 // not compressed
		binary.BigEndian.PutUint32(framedData[1:5], uint32(len(protoData)))
		copy(framedData[5:], protoData)

		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/grpc+proto")
			w.WriteHeader(200)
			w.Write(framedData)
		})
		defer server.Close()

		// With formatting, gRPC response is unframed and protobuf is parsed.
		res := runFetch(t, fetchPath, server.URL, "--format", "on")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "1:")
		assertBufContains(t, res.stdout, "42")
		assertBufContains(t, res.stdout, "2:")
		assertBufContains(t, res.stdout, "grpc test")
	})

	t.Run("grpc streaming response", func(t *testing.T) {
		t.Parallel()
		// Build 3 separate gRPC-framed protobuf messages.
		makeFrame := func(fieldNum protowire.Number, value string) []byte {
			var protoData []byte
			protoData = protowire.AppendTag(protoData, fieldNum, protowire.BytesType)
			protoData = protowire.AppendString(protoData, value)
			framedData := make([]byte, 5+len(protoData))
			framedData[0] = 0 // not compressed
			binary.BigEndian.PutUint32(framedData[1:5], uint32(len(protoData)))
			copy(framedData[5:], protoData)
			return framedData
		}

		frame1 := makeFrame(1, "message one")
		frame2 := makeFrame(1, "message two")
		frame3 := makeFrame(1, "message three")

		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/grpc+proto")
			w.WriteHeader(200)
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", 500)
				return
			}
			w.Write(frame1)
			flusher.Flush()
			w.Write(frame2)
			flusher.Flush()
			w.Write(frame3)
			flusher.Flush()
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--format", "on")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "message one")
		assertBufContains(t, res.stdout, "message two")
		assertBufContains(t, res.stdout, "message three")
	})

	t.Run("grpc streaming error status", func(t *testing.T) {
		t.Parallel()
		// Build a single gRPC-framed protobuf message.
		var protoData []byte
		protoData = protowire.AppendTag(protoData, 1, protowire.BytesType)
		protoData = protowire.AppendString(protoData, "partial data")
		framedData := make([]byte, 5+len(protoData))
		framedData[0] = 0
		binary.BigEndian.PutUint32(framedData[1:5], uint32(len(protoData)))
		copy(framedData[5:], protoData)

		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/grpc+proto")
			w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
			w.WriteHeader(200)
			w.Write(framedData)
			w.(http.Flusher).Flush()
			// Set trailers after body.
			w.Header().Set("Grpc-Status", "13")      // INTERNAL
			w.Header().Set("Grpc-Message", "oh no!") // error message
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL+"/pkg.Svc/Method", "--grpc", "--http", "1", "--format", "on")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "INTERNAL")
		assertBufContains(t, res.stderr, "oh no!")
	})

	t.Run("grpc client streaming", func(t *testing.T) {
		t.Parallel()
		// Build a FileDescriptorSet with a client-streaming method.
		boolTrue := true
		strType := descriptorpb.FieldDescriptorProto_TYPE_STRING
		int64Type := descriptorpb.FieldDescriptorProto_TYPE_INT64
		fds := &descriptorpb.FileDescriptorSet{
			File: []*descriptorpb.FileDescriptorProto{
				{
					Name:    new("stream.proto"),
					Package: new("streampkg"),
					Syntax:  new("proto3"),
					MessageType: []*descriptorpb.DescriptorProto{
						{
							Name: new("StreamRequest"),
							Field: []*descriptorpb.FieldDescriptorProto{
								{
									Name:   new("value"),
									Number: new(int32(1)),
									Type:   &strType,
								},
							},
						},
						{
							Name: new("StreamResponse"),
							Field: []*descriptorpb.FieldDescriptorProto{
								{
									Name:   new("count"),
									Number: new(int32(1)),
									Type:   &int64Type,
								},
							},
						},
					},
					Service: []*descriptorpb.ServiceDescriptorProto{
						{
							Name: new("StreamService"),
							Method: []*descriptorpb.MethodDescriptorProto{
								{
									Name:            new("ClientStream"),
									InputType:       new(".streampkg.StreamRequest"),
									OutputType:      new(".streampkg.StreamResponse"),
									ClientStreaming: &boolTrue,
								},
							},
						},
					},
				},
			},
		}

		// Serialize the descriptor set to a temp file.
		descData, err := protoMarshal.Marshal(fds)
		if err != nil {
			t.Fatalf("failed to marshal descriptor set: %v", err)
		}
		descFile := filepath.Join(t.TempDir(), "stream.pb")
		if err := os.WriteFile(descFile, descData, 0644); err != nil {
			t.Fatalf("failed to write descriptor file: %v", err)
		}

		// Server reads gRPC frames from request body, counts them,
		// and returns count as a gRPC-framed protobuf response.
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			// Count incoming gRPC frames.
			var count int
			for {
				var header [5]byte
				_, err := io.ReadFull(r.Body, header[:])
				if err != nil {
					break
				}
				length := binary.BigEndian.Uint32(header[1:5])
				if length > 0 {
					buf := make([]byte, length)
					_, err = io.ReadFull(r.Body, buf)
					if err != nil {
						break
					}
				}
				count++
			}

			// Build response: field 1 (count) as varint.
			var respData []byte
			respData = protowire.AppendTag(respData, 1, protowire.VarintType)
			respData = protowire.AppendVarint(respData, uint64(count))

			// Frame the response.
			framedResp := make([]byte, 5+len(respData))
			framedResp[0] = 0
			binary.BigEndian.PutUint32(framedResp[1:5], uint32(len(respData)))
			copy(framedResp[5:], respData)

			w.Header().Set("Content-Type", "application/grpc+proto")
			w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			w.WriteHeader(200)
			w.Write(framedResp)
		})
		t.Cleanup(func() { server.Close() })

		t.Run("multiple messages", func(t *testing.T) {
			t.Parallel()
			data := `{"value":"one"}{"value":"two"}{"value":"three"}`
			res := runFetch(t, fetchPath,
				server.URL+"/streampkg.StreamService/ClientStream",
				"--grpc", "--proto-desc", descFile,
				"-d", data,
				"--http", "1", "--format", "on")
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "3")
		})

		t.Run("single message", func(t *testing.T) {
			t.Parallel()
			data := `{"value":"only"}`
			res := runFetch(t, fetchPath,
				server.URL+"/streampkg.StreamService/ClientStream",
				"--grpc", "--proto-desc", descFile,
				"-d", data,
				"--http", "1", "--format", "on")
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "1")
		})

		t.Run("empty stream", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath,
				server.URL+"/streampkg.StreamService/ClientStream",
				"--grpc", "--proto-desc", descFile,
				"--http", "1", "--format", "on")
			assertExitCode(t, 0, res)
		})
	})

	t.Run("proto flags mutual exclusivity", func(t *testing.T) {
		t.Parallel()
		// proto-file and proto-desc cannot be used together
		// Create temp files so we get past file existence validation
		tmpDir := t.TempDir()
		protoFile := filepath.Join(tmpDir, "a.proto")
		descFile := filepath.Join(tmpDir, "b.pb")
		os.WriteFile(protoFile, []byte("syntax = \"proto3\";"), 0644)
		os.WriteFile(descFile, []byte{}, 0644)

		res := runFetch(t, fetchPath, "http://example.com/svc/Method", "--grpc", "--proto-file", protoFile, "--proto-desc", descFile)
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "cannot be used together")
	})

	t.Run("proto-file requires protoc", func(t *testing.T) {
		t.Parallel()
		// If protoc isn't found, we should get a helpful error.
		// This test will only fail if protoc is not installed.
		// When protoc IS installed, it should fail because the file doesn't exist.
		res := runFetch(t, fetchPath, "http://example.com/svc/Method", "--grpc", "--proto-file", "/nonexistent/file.proto")
		assertExitCode(t, 1, res)
		// Should either complain about protoc not found or file not found
		if !strings.Contains(res.stderr.String(), "protoc") && !strings.Contains(res.stderr.String(), "exist") {
			t.Fatalf("expected error about protoc or file not found, got: %s", res.stderr.String())
		}
	})

	t.Run("proto-desc file not found", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "http://example.com/svc/Method", "--grpc", "--proto-desc", "/nonexistent/file.pb")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "does not exist")
	})

	t.Run("grpc reflection discovery and calls", func(t *testing.T) {
		t.Parallel()

		t.Run("tls reflection supports list describe and json call", func(t *testing.T) {
			t.Parallel()
			server := startReflectionGRPCServer(t, true, true)
			t.Cleanup(server.cleanup)

			res := runFetch(t, fetchPath, "--grpc-list", "--ca-cert", server.caCertPath, server.url)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "grpc.health.v1.Health")

			res = runFetch(t, fetchPath, "--grpc-describe", "grpc.health.v1.Health/Check", "--ca-cert", server.caCertPath, server.url)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "method grpc.health.v1.Health/Check")
			assertBufContains(t, res.stdout, "rpc: unary")
			assertBufContains(t, res.stdout, "request: grpc.health.v1.HealthCheckRequest")

			res = runFetch(t, fetchPath,
				server.url+"/grpc.health.v1.Health/Check",
				"--grpc", "--ca-cert", server.caCertPath,
				"-j", `{"service":""}`,
				"--format", "on",
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, `"status": "SERVING"`)
		})

		t.Run("plaintext h2c reflection works for local servers", func(t *testing.T) {
			t.Parallel()
			server := startReflectionGRPCServer(t, false, true)
			t.Cleanup(server.cleanup)

			res := runFetch(t, fetchPath, "--grpc-list", server.url)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "grpc.health.v1.Health")

			res = runFetch(t, fetchPath,
				server.url+"/grpc.health.v1.Health/Check",
				"--grpc",
				"-j", `{"service":""}`,
				"--format", "on",
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, `"status": "SERVING"`)
		})

		t.Run("reflection unavailable errors are actionable", func(t *testing.T) {
			t.Parallel()
			server := startReflectionGRPCServer(t, false, false)
			t.Cleanup(server.cleanup)

			res := runFetch(t, fetchPath, "--grpc-list", server.url)
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "gRPC reflection is unavailable")
			assertBufContains(t, res.stderr, "--proto-file")

			res = runFetch(t, fetchPath,
				server.url+"/grpc.health.v1.Health/Check",
				"--grpc",
				"-j", `{"service":""}`,
			)
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "gRPC reflection is unavailable")
			assertBufContains(t, res.stderr, "--proto-desc")

			res = runFetch(t, fetchPath,
				server.url+"/grpc.health.v1.Health/Check",
				"--grpc", "--format", "on",
			)
			assertExitCode(t, 0, res)
			assertBufNotEmpty(t, res.stdout)
		})

		t.Run("v1alpha server that sends one file for each request", func(t *testing.T) {
			t.Parallel()
			server := startGRPCServer(t, newSingleFileReflectionHandler(t), false)
			t.Cleanup(server.cleanup)

			res := runFetch(t, fetchPath, "--grpc-describe", "test.Echo/Send", server.url)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "request: test.Message")

			for _, tt := range []struct{ typeName, want string }{
				{"test.Item", `"value": "hello"`},
				// The service does not import this type.
				{"test.Hidden", `"secret": "hello"`},
				// The value is shown without a schema if its type is unknown.
				{"test.Unknown", `"hello"`},
			} {
				server := startGRPCServer(t, newSingleFileReflectionHandler(t, tt.typeName), false)
				t.Cleanup(server.cleanup)
				res = runFetch(t, fetchPath,
					server.url+"/test.Echo/Send", "--grpc", "--format", "on",
					"-j", `{"payload":{"@type":"type.googleapis.com/test.Item","value":"hello"}}`,
				)
				assertExitCode(t, 0, res)
				assertBufContains(t, res.stdout, tt.want)
				assertBufContains(t, res.stdout, "type.googleapis.com/"+tt.typeName)
			}
		})

		t.Run("local schema discovery runs offline and wins over reflection", func(t *testing.T) {
			t.Parallel()
			descFile := writeHealthDescriptorSet(t)

			res := runFetch(t, fetchPath, "--grpc-list", "--proto-desc", descFile)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "grpc.health.v1.Health")

			res = runFetch(t, fetchPath,
				"--grpc-describe", "grpc.health.v1.Health",
				"--proto-desc", descFile,
				"http://127.0.0.1:1",
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "service grpc.health.v1.Health")
		})
	})

	t.Run("update", func(t *testing.T) {
		t.Parallel()
		// Copy the binary to a test-specific directory so the update
		// test doesn't modify the shared fetchPath.
		updateDir := t.TempDir()
		if runtime.GOOS == "windows" {
			// Wait for Windows self-delete helper processes to finish before
			// t.TempDir removes updateDir, even if an earlier assertion fails.
			t.Cleanup(func() {
				waitForUpdateDirCleanup(t, updateDir, 15*time.Second)
			})
		}
		// Self-update intentionally rejects group/world-writable replacement
		// directories, so make the test fixture match the production preflight.
		if err := os.Chmod(updateDir, 0700); err != nil {
			t.Fatal(err)
		}
		updateFetchPath := filepath.Join(updateDir, getExeName())
		copyFile(t, fetchPath, updateFetchPath)

		var empty string
		var urlStr atomic.Pointer[string]
		urlStr.Store(&empty)
		var newVersion atomic.Pointer[string]
		newVersion.Store(&version)
		var updateRequests atomic.Int64
		buildArtifact := func() []byte {
			f, err := os.Open(updateFetchPath)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			stat, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}

			buf := new(bytes.Buffer)
			if runtime.GOOS == "windows" {
				zw := zip.NewWriter(buf)
				h, err := zip.FileInfoHeader(stat)
				if err != nil {
					t.Fatal(err)
				}
				hw, err := zw.CreateHeader(h)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = io.Copy(hw, f); err != nil {
					t.Fatal(err)
				}
				if err := zw.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				gw := gzip.NewWriter(buf)
				tw := tar.NewWriter(gw)
				h, err := tar.FileInfoHeader(stat, "")
				if err != nil {
					t.Fatal(err)
				}
				if err := tw.WriteHeader(h); err != nil {
					t.Fatal(err)
				}
				if _, err := io.Copy(tw, f); err != nil {
					t.Fatal(err)
				}
				if err := tw.Close(); err != nil {
					t.Fatal(err)
				}
				if err := gw.Close(); err != nil {
					t.Fatal(err)
				}
			}
			return buf.Bytes()
		}
		artifact := buildArtifact()
		artifactDigest := sha256.Sum256(artifact)

		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			updateRequests.Add(1)
			if r.URL.Path != "/artifact" && r.URL.Path != "/artifact.sha256" {
				type Asset struct {
					Name string `json:"name"`
					URL  string `json:"browser_download_url"`
				}
				type Release struct {
					TagName string  `json:"tag_name"`
					Assets  []Asset `json:"assets"`
				}

				w.WriteHeader(200)
				rel := Release{TagName: *newVersion.Load()}
				suffix := "tar.gz"
				if runtime.GOOS == "windows" {
					suffix = "zip"
				}
				name := fmt.Sprintf("fetch-%s-%s-%s.%s", *newVersion.Load(), runtime.GOOS, runtime.GOARCH, suffix)
				rel.Assets = append(rel.Assets,
					Asset{Name: name, URL: *urlStr.Load() + "/artifact"},
					Asset{Name: name + ".sha256", URL: *urlStr.Load() + "/artifact.sha256"},
				)
				data, _ := json.Marshal(rel)
				_, _ = w.Write(append(data, '\n'))
				return
			}

			if r.URL.Path == "/artifact.sha256" {
				fmt.Fprintf(w, "%x  fetch.%s\n", artifactDigest, runtime.GOOS)
				return
			}
			w.WriteHeader(200)
			_, _ = w.Write(artifact)
		})
		defer server.Close()
		urlStr.Store(&server.URL)

		updateHome := t.TempDir()
		updateTmp := filepath.Join(updateHome, "tmp")
		if err := os.MkdirAll(updateTmp, 0o700); err != nil {
			t.Fatal(err)
		}
		updateEnv := []string{
			"FETCH_INTERNAL_UPDATE_URL=" + server.URL,
			"HOME=" + updateHome,
			"USERPROFILE=" + updateHome,
			"XDG_CONFIG_HOME=" + filepath.Join(updateHome, "config"),
			"XDG_CACHE_HOME=" + filepath.Join(updateHome, "cache"),
			"APPDATA=" + filepath.Join(updateHome, "config"),
			"LOCALAPPDATA=" + filepath.Join(updateHome, "cache"),
			"TMPDIR=" + updateTmp,
			"TMP=" + updateTmp,
			"TEMP=" + updateTmp,
		}

		// Set an older modification time so replacement always produces a
		// distinct timestamp even on filesystems with coarse granularity.
		oldTime := time.Now().Add(-time.Minute).Truncate(time.Second)
		if err := os.Chtimes(updateFetchPath, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		origModTime := getModTime(t, updateFetchPath)

		// Test update using latest version.
		res := runFetchOpts(t, updateFetchPath, fetchOpts{env: updateEnv}, server.URL, "--update")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "Already using the latest version")
		if s := listFiles(t, filepath.Dir(updateFetchPath)); len(s) > 1 {
			t.Fatalf("unexpected files after updating: %v", s)
		}
		if !getModTime(t, updateFetchPath).Equal(origModTime) {
			t.Fatal("mod times after non-update are not equal")
		}

		// Test full update.
		newStr := "v(new)"
		newVersion.Store(&newStr)
		res = runFetchOpts(t, updateFetchPath, fetchOpts{env: updateEnv}, server.URL, "--update")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "Updated fetch:")
		assertBufContains(t, res.stderr, "Changelog:")
		if runtime.GOOS == "windows" {
			waitForUpdateDirCleanup(t, filepath.Dir(updateFetchPath), 15*time.Second)
		}
		if s := listFiles(t, filepath.Dir(updateFetchPath)); len(s) > 1 {
			t.Fatalf("unexpected files after updating: %v", s)
		}
		// Verify that the mod time has changed on the file.
		afterModTime := getModTime(t, updateFetchPath)
		if origModTime.Equal(afterModTime) {
			t.Fatal("mod times are equal")
		}

		// Ensure the new fetch binary still works.
		res = runFetchOpts(t, updateFetchPath, fetchOpts{env: updateEnv}, "--version")
		assertExitCode(t, 0, res)

		// Test dry-run update when already on latest version.
		newVersion.Store(&version)
		dryRunModTime := getModTime(t, updateFetchPath)
		res = runFetchOpts(t, updateFetchPath, fetchOpts{env: updateEnv}, server.URL, "--update", "--dry-run")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "Already using the latest version")
		if !getModTime(t, updateFetchPath).Equal(dryRunModTime) {
			t.Fatal("binary was modified during dry-run update (same version)")
		}

		// Test dry-run update when a new version is available.
		newVersion.Store(&newStr)
		dryRunModTime = getModTime(t, updateFetchPath)
		res = runFetchOpts(t, updateFetchPath, fetchOpts{env: updateEnv}, server.URL, "--update", "--dry-run")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "Update available")
		assertBufContains(t, res.stderr, newStr)
		assertBufNotContains(t, res.stderr, "Updated fetch:")
		assertBufNotContains(t, res.stderr, "Downloading")
		if !getModTime(t, updateFetchPath).Equal(dryRunModTime) {
			t.Fatal("binary was modified during dry-run update")
		}

		// Metadata-only commands should not start background auto-updates.
		metadataRequests := updateRequests.Load()
		metadataModTime := getModTime(t, updateFetchPath)
		res = runFetchOpts(t, updateFetchPath, fetchOpts{env: updateEnv}, "--version", "--auto-update", "0s")
		assertExitCode(t, 0, res)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if updateRequests.Load() != metadataRequests {
				t.Fatal("metadata command started an auto-update request")
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !getModTime(t, updateFetchPath).Equal(metadataModTime) {
			t.Fatal("metadata command modified the binary")
		}

		// Test the auto-update functionality.
		if err := os.Chtimes(updateFetchPath, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		beforeAutoUpdateModTime := getModTime(t, updateFetchPath)
		res = runFetchOpts(t, updateFetchPath, fetchOpts{env: updateEnv}, server.URL, "--auto-update", "0s")
		assertExitCode(t, 0, res)
		autoUpdateDeadline := time.Now().Add(30 * time.Second)
		for {
			mt := getOptionalModTime(t, updateFetchPath)
			if mt != nil && !mt.Equal(beforeAutoUpdateModTime) {
				break
			}
			if time.Now().After(autoUpdateDeadline) {
				t.Fatalf("timed out waiting for self-update to complete (files=%v)", listFiles(t, filepath.Dir(updateFetchPath)))
			}
			time.Sleep(100 * time.Millisecond)
		}
		if runtime.GOOS == "windows" {
			waitForUpdateDirCleanup(t, filepath.Dir(updateFetchPath), 15*time.Second)
		}

		// Ensure the new fetch binary still works.
		res = runFetchOpts(t, updateFetchPath, fetchOpts{env: updateEnv}, "--version")
		assertExitCode(t, 0, res)
	})

	t.Run("mtls", func(t *testing.T) {
		t.Parallel()
		mtlsDir := t.TempDir()

		// Generate test CA, server cert, and client cert.
		caCert, caKey := generateCACert(t)
		serverCert, serverKey := generateCert(t, caCert, caKey, "server")
		clientCert, clientKey := generateCert(t, caCert, caKey, "client")

		// Write certs to temp files.
		caCertPath := writeTempPEM(t, mtlsDir, "ca.crt", "CERTIFICATE", caCert.Raw)
		serverCertPath := writeTempPEM(t, mtlsDir, "server.crt", "CERTIFICATE", serverCert.Raw)
		serverKeyPath := writeTempPEM(t, mtlsDir, "server.key", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(serverKey))
		clientCertPath := writeTempPEM(t, mtlsDir, "client.crt", "CERTIFICATE", clientCert.Raw)
		clientKeyPath := writeTempPEM(t, mtlsDir, "client.key", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(clientKey))

		// Create combined cert+key file.
		combinedPath := filepath.Join(mtlsDir, "client-combined.pem")
		combinedData := append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Raw}),
			pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(clientKey)})...,
		)
		if err := os.WriteFile(combinedPath, combinedData, 0600); err != nil {
			t.Fatalf("unable to write combined pem: %s", err.Error())
		}

		// Create mTLS server.
		server := startMTLSServer(t, serverCertPath, serverKeyPath, caCertPath)
		t.Cleanup(func() { server.Close() })

		t.Run("successful mtls with separate cert and key", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--ca-cert", caCertPath,
				"--cert", clientCertPath,
				"--key", clientKeyPath,
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stderr, "200 OK")
			assertBufEquals(t, res.stdout, "mtls-success")
		})

		t.Run("CLI key pairs with configured certificate", func(t *testing.T) {
			configPath := filepath.Join(mtlsDir, "client-config")
			configData := []byte("ca-cert = " + caCertPath + "\ncert = " + clientCertPath + "\n")
			if err := os.WriteFile(configPath, configData, 0600); err != nil {
				t.Fatalf("unable to write client config: %s", err)
			}
			res := runFetch(t, fetchPath, "--config", configPath, "--key", clientKeyPath, server.URL)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stderr, "200 OK")
			assertBufEquals(t, res.stdout, "mtls-success")
		})

		t.Run("successful mtls with combined cert+key file", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--ca-cert", caCertPath,
				"--cert", combinedPath,
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stderr, "200 OK")
			assertBufEquals(t, res.stdout, "mtls-success")
		})

		t.Run("missing client cert fails", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--ca-cert", caCertPath,
			)
			assertExitCode(t, 1, res)
			// Server requires client cert, so connection should fail.
			assertBufContains(t, res.stderr, "error")
		})

		t.Run("cert without key fails", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--ca-cert", caCertPath,
				"--cert", clientCertPath,
			)
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "may require a private key")
		})

		t.Run("key without cert fails", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--ca-cert", caCertPath,
				"--key", clientKeyPath,
			)
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "'--key' requires '--cert'")
		})

		t.Run("cert file not found", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--cert", "/nonexistent/client.crt",
				"--key", clientKeyPath,
			)
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "does not exist")
		})

		t.Run("key file not found", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--cert", clientCertPath,
				"--key", "/nonexistent/client.key",
			)
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "does not exist")
		})
	})

	t.Run("inspect-tls", func(t *testing.T) {
		t.Parallel()
		tlsDir := t.TempDir()

		// Generate test CA and server cert with SANs.
		caCert, caKey := generateCACert(t)
		serverCert, serverKey := generateCert(t, caCert, caKey, "test-server")
		caCertPath := writeTempPEM(t, tlsDir, "inspect-ca.crt", "CERTIFICATE", caCert.Raw)
		serverCertPath := writeTempPEM(t, tlsDir, "inspect-server.crt", "CERTIFICATE", serverCert.Raw)
		serverKeyPath := writeTempPEM(t, tlsDir, "inspect-server.key", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(serverKey))

		// Start a TLS server.
		tlsCert, err := tls.LoadX509KeyPair(serverCertPath, serverKeyPath)
		if err != nil {
			t.Fatalf("unable to load server cert: %s", err.Error())
		}
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "tls-body")
		}))
		server.TLS = &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			NextProtos:   []string{"h2", "http/1.1"},
		}
		server.StartTLS()
		t.Cleanup(func() { server.Close() })

		t.Run("shows verbose output by default", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--inspect-tls",
				"--ca-cert", caCertPath,
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "Server chain")
			assertBufContains(t, res.stdout, "test-server")
			assertBufContains(t, res.stdout, "Verification: verified for")
			assertBufContains(t, res.stdout, "Trust anchor: Test CA")
			assertBufContains(t, res.stdout, "Verified path")
			// The server chain contains only certificates sent by the peer.
			// The verified path also includes the local trust anchor.
			// Body should NOT be printed.
			assertBufEmpty(t, res.stderr)
		})

		t.Run("shows TLS version", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--inspect-tls",
				"--ca-cert", caCertPath,
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "Protocol: TLS 1.3")
			assertBufEmpty(t, res.stderr)
		})

		t.Run("shows default ALPN negotiation", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--inspect-tls",
				"--ca-cert", caCertPath,
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "ALPN: h2")
			assertBufEmpty(t, res.stderr)
		})

		t.Run("honors HTTP/1 ALPN setting", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--inspect-tls",
				"--http", "1",
				"--ca-cert", caCertPath,
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "ALPN: http/1.1")
			assertBufEmpty(t, res.stderr)
		})

		t.Run("shows SANs by default", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--inspect-tls",
				"--ca-cert", caCertPath,
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "SANs:")
			assertBufContains(t, res.stdout, "localhost")
			assertBufEmpty(t, res.stderr)
		})

		t.Run("shows expiry info", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--inspect-tls",
				"--ca-cert", caCertPath,
			)
			assertExitCode(t, 0, res)
			// The test cert expires in 1 hour, so it is listed as expiring today.
			assertBufContains(t, res.stdout, "expires ")
			assertBufEmpty(t, res.stderr)
		})

		t.Run("reports untrusted certificate after handshake", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL, "--inspect-tls")
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stdout, "Verification: FAILED")
			assertBufContains(t, res.stdout, "Verification error:")
			assertBufContains(t, res.stdout, "Certificate: test-server")
			assertBufEmpty(t, res.stderr)
			if strings.Contains(res.stdout.String(), "If you absolutely trust the server") {
				t.Fatal("inspection should not recommend rerunning with --insecure")
			}
		})

		t.Run("insecure ignores verification failure", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--inspect-tls",
				"--insecure",
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stdout, "Verification: FAILED (ignored by --insecure)")
			assertBufContains(t, res.stdout, "Certificate: test-server")
			assertBufEmpty(t, res.stderr)
		})

		t.Run("rejects http url", func(t *testing.T) {
			t.Parallel()
			httpServer := startServer(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, "ok")
			})
			defer httpServer.Close()

			res := runFetch(t, fetchPath, httpServer.URL, "--inspect-tls")
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "--inspect-tls requires an HTTPS URL")
		})

		t.Run("verbose flag does not change inspection output", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--inspect-tls",
				"--ca-cert", caCertPath,
				"-v",
			)
			assertExitCode(t, 0, res)
			// No HTTP request is made, so no response metadata.
			assertBufContains(t, res.stdout, "Server chain")
			assertBufEmpty(t, res.stderr)
		})

		t.Run("warns when timing flag is used", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--inspect-tls",
				"--timing",
				"--ca-cert", caCertPath,
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stderr, "--inspect-tls ignores: --timing")
			assertBufContains(t, res.stdout, "Certificate: test-server")
		})

		t.Run("warns on incompatible flags", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, server.URL,
				"--inspect-tls",
				"--ca-cert", caCertPath,
				"-d", "hello",
				"--timing",
			)
			assertExitCode(t, 0, res)
			assertBufContains(t, res.stderr, "--inspect-tls ignores:")
			assertBufContains(t, res.stderr, "--data/--json/--xml")
			assertBufContains(t, res.stderr, "--timing")
			assertBufContains(t, res.stdout, "Certificate: test-server")
		})
	})

	t.Run("session", func(t *testing.T) {
		t.Parallel()
		t.Run("cookies persist across requests", func(t *testing.T) {
			t.Parallel()
			sessDir := t.TempDir()
			sessEnv := []string{"FETCH_INTERNAL_SESSIONS_DIR=" + sessDir}

			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/login" {
					http.SetCookie(w, &http.Cookie{
						Name:  "session_id",
						Value: "abc123",
						Path:  "/",
					})
					io.WriteString(w, "logged in")
					return
				}
				if r.URL.Path == "/dashboard" {
					cookie, err := r.Cookie("session_id")
					if err != nil || cookie.Value != "abc123" {
						w.WriteHeader(401)
						io.WriteString(w, "unauthorized")
						return
					}
					io.WriteString(w, "welcome")
					return
				}
			})
			defer server.Close()

			// First request: server sets cookie.
			res := runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, server.URL+"/login", "--session", "integ-test")
			assertExitCode(t, 0, res)
			assertBufEquals(t, res.stdout, "logged in")

			// Second request: cookie is sent automatically.
			res = runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, server.URL+"/dashboard", "--session", "integ-test")
			assertExitCode(t, 0, res)
			assertBufEquals(t, res.stdout, "welcome")

			// Without session: cookie is NOT sent.
			res = runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, server.URL+"/dashboard")
			assertExitCode(t, 4, res)
			assertBufEquals(t, res.stdout, "unauthorized")
		})

		t.Run("expired cookies are not sent", func(t *testing.T) {
			t.Parallel()
			sessDir := t.TempDir()
			sessEnv := []string{"FETCH_INTERNAL_SESSIONS_DIR=" + sessDir}

			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/set" {
					http.SetCookie(w, &http.Cookie{
						Name:    "expired",
						Value:   "old",
						Path:    "/",
						Expires: time.Now().Add(-time.Hour),
					})
					http.SetCookie(w, &http.Cookie{
						Name:    "valid",
						Value:   "yes",
						Path:    "/",
						Expires: time.Now().Add(time.Hour),
					})
					return
				}
				if r.URL.Path == "/check" {
					_, err := r.Cookie("expired")
					if err == nil {
						w.WriteHeader(400)
						io.WriteString(w, "expired cookie was sent")
						return
					}
					cookie, err := r.Cookie("valid")
					if err != nil || cookie.Value != "yes" {
						w.WriteHeader(400)
						io.WriteString(w, "valid cookie missing")
						return
					}
					io.WriteString(w, "ok")
					return
				}
			})
			defer server.Close()

			res := runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, server.URL+"/set", "--session", "expiry-integ")
			assertExitCode(t, 0, res)

			res = runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, server.URL+"/check", "--session", "expiry-integ")
			assertExitCode(t, 0, res)
			assertBufEquals(t, res.stdout, "ok")
		})

		t.Run("different session names are isolated", func(t *testing.T) {
			t.Parallel()
			sessDir := t.TempDir()
			sessEnv := []string{"FETCH_INTERNAL_SESSIONS_DIR=" + sessDir}

			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/set" {
					http.SetCookie(w, &http.Cookie{
						Name:  "token",
						Value: r.URL.Query().Get("v"),
						Path:  "/",
					})
					return
				}
				if r.URL.Path == "/get" {
					cookie, err := r.Cookie("token")
					if err != nil {
						io.WriteString(w, "none")
						return
					}
					io.WriteString(w, cookie.Value)
					return
				}
			})
			defer server.Close()

			// Set different cookies in different sessions.
			res := runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, server.URL+"/set?v=alpha", "--session", "sess-a")
			assertExitCode(t, 0, res)

			res = runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, server.URL+"/set?v=beta", "--session", "sess-b")
			assertExitCode(t, 0, res)

			// Verify sessions are isolated.
			res = runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, server.URL+"/get", "--session", "sess-a")
			assertExitCode(t, 0, res)
			assertBufEquals(t, res.stdout, "alpha")

			res = runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, server.URL+"/get", "--session", "sess-b")
			assertExitCode(t, 0, res)
			assertBufEquals(t, res.stdout, "beta")
		})

		t.Run("invalid session name rejected", func(t *testing.T) {
			t.Parallel()
			sessEnv := []string{"FETCH_INTERNAL_SESSIONS_DIR=" + t.TempDir()}
			res := runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, "http://example.com", "--session", "../evil")
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "session")
		})
	})

	t.Run("copy", func(t *testing.T) {
		t.Parallel()
		t.Run("stdout still has body", func(t *testing.T) {
			t.Parallel()
			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(200)
				io.WriteString(w, `{"hello":"world"}`)
			})
			defer server.Close()

			res := runFetch(t, fetchPath, "--copy", "--no-pager", "--format=off", server.URL)
			assertExitCode(t, 0, res)
			assertBufEquals(t, res.stdout, `{"hello":"world"}`)
		})

		t.Run("works with output flag", func(t *testing.T) {
			t.Parallel()
			const data = "file and clipboard data"
			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				io.WriteString(w, data)
			})
			defer server.Close()

			dir, err := os.MkdirTemp("", "")
			if err != nil {
				t.Fatalf("unable to create temp dir: %s", err.Error())
			}
			defer os.RemoveAll(dir)

			path := filepath.Join(dir, "output")
			res := runFetch(t, fetchPath, "--copy", "-o", path, server.URL)
			assertExitCode(t, 0, res)

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("unable to read output file: %s", err.Error())
			}
			if string(raw) != data {
				t.Fatalf("unexpected data in output file: %q", raw)
			}
		})

		t.Run("head request with copy", func(t *testing.T) {
			t.Parallel()
			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
			})
			defer server.Close()

			res := runFetch(t, fetchPath, "--copy", "-m", "HEAD", server.URL)
			assertExitCode(t, 0, res)
			assertBufEmpty(t, res.stdout)
		})

		t.Run("copy with silent mode", func(t *testing.T) {
			t.Parallel()
			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(200)
				io.WriteString(w, "silent copy")
			})
			defer server.Close()

			res := runFetch(t, fetchPath, "--copy", "-s", "--no-pager", server.URL)
			assertExitCode(t, 0, res)
			assertBufEquals(t, res.stdout, "silent copy")
			// In silent mode, stderr should not contain response metadata.
			assertBufNotContains(t, res.stderr, "200 OK")
		})

		t.Run("copy with SSE response", func(t *testing.T) {
			t.Parallel()
			const data = "data:{\"key\":\"val\"}\n\nevent:ev1\ndata: hello\n\n"
			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(200)
				io.WriteString(w, data)
			})
			defer server.Close()

			res := runFetch(t, fetchPath, "--copy", "--no-pager", "--format", "off", server.URL)
			assertExitCode(t, 0, res)
			assertBufEquals(t, res.stdout, data)
			assertBufNotContains(t, res.stderr, "not supported")
		})

		t.Run("copy with NDJSON response", func(t *testing.T) {
			t.Parallel()
			const data = "{\"a\":1}\n{\"b\":2}\n"
			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/x-ndjson")
				w.WriteHeader(200)
				io.WriteString(w, data)
			})
			defer server.Close()

			res := runFetch(t, fetchPath, "--copy", "--no-pager", "--format", "off", server.URL)
			assertExitCode(t, 0, res)
			assertBufEquals(t, res.stdout, data)
			assertBufNotContains(t, res.stderr, "not supported")
		})
	})

	t.Run("discard", func(t *testing.T) {
		t.Parallel()
		t.Run("basic", func(t *testing.T) {
			t.Parallel()
			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				io.WriteString(w, "hello world")
			})
			defer server.Close()

			res := runFetch(t, fetchPath, "--discard", server.URL)
			assertExitCode(t, 0, res)
			assertBufEmpty(t, res.stdout)
		})

		t.Run("with verbose", func(t *testing.T) {
			t.Parallel()
			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Test", "value")
				w.WriteHeader(200)
				io.WriteString(w, "body content")
			})
			defer server.Close()

			res := runFetch(t, fetchPath, "--discard", "-v", server.URL)
			assertExitCode(t, 0, res)
			assertBufEmpty(t, res.stdout)
			assertBufContains(t, res.stderr, "x-test")
		})

		t.Run("with timing", func(t *testing.T) {
			t.Parallel()
			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				io.WriteString(w, "body content")
			})
			defer server.Close()

			res := runFetch(t, fetchPath, "--discard", "--timing", server.URL)
			assertExitCode(t, 0, res)
			assertBufEmpty(t, res.stdout)
			assertBufContains(t, res.stderr, "TTFB")
		})

		t.Run("error status", func(t *testing.T) {
			t.Parallel()
			server := startServer(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(404)
				io.WriteString(w, "not found")
			})
			defer server.Close()

			res := runFetch(t, fetchPath, "--discard", server.URL)
			assertExitCode(t, 4, res)
			assertBufEmpty(t, res.stdout)
		})

		t.Run("exclusive with output", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, "--discard", "-o", "file.txt", "http://example.com")
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "cannot be used together")
		})

		t.Run("exclusive with copy", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, "--discard", "--copy", "http://example.com")
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "cannot be used together")
		})

		t.Run("exclusive with remote-name", func(t *testing.T) {
			t.Parallel()
			res := runFetch(t, fetchPath, "--discard", "-O", "http://example.com")
			assertExitCode(t, 1, res)
			assertBufContains(t, res.stderr, "cannot be used together")
		})
	})

	t.Run("retry on 503", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			n := count.Add(1)
			if n <= 2 {
				w.WriteHeader(503)
				return
			}
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "3", "--retry-delay", "0.01")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
		assertBufContains(t, res.stderr, "retry")
		if count.Load() != 3 {
			t.Fatalf("expected 3 requests, got %d", count.Load())
		}
	})

	t.Run("retry on 502", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			n := count.Add(1)
			if n <= 1 {
				w.WriteHeader(502)
				return
			}
			io.WriteString(w, "recovered")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "2", "--retry-delay", "0.01")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "recovered")
	})

	t.Run("retry on 504", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			n := count.Add(1)
			if n <= 1 {
				w.WriteHeader(504)
				return
			}
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "1", "--retry-delay", "0.01")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
	})

	t.Run("retry on 429", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			n := count.Add(1)
			if n <= 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(429)
				return
			}
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "1", "--retry-delay", "0.01")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
	})

	t.Run("no retry on 404", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			w.WriteHeader(404)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "3", "--retry-delay", "0.01")
		assertExitCode(t, 4, res)
		assertBufNotContains(t, res.stderr, "retry")
		if count.Load() != 1 {
			t.Fatalf("expected 1 request (no retries), got %d", count.Load())
		}
	})

	t.Run("no retry on 200", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "3", "--retry-delay", "0.01")
		assertExitCode(t, 0, res)
		if count.Load() != 1 {
			t.Fatalf("expected 1 request, got %d", count.Load())
		}
	})

	t.Run("retry exhausted", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			w.WriteHeader(503)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "2", "--retry-delay", "0.01")
		assertExitCode(t, 5, res)
		if count.Load() != 3 { // 1 initial + 2 retries
			t.Fatalf("expected 3 requests, got %d", count.Load())
		}
	})

	t.Run("retry with request body", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		var lastBody atomic.Pointer[string]
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			s := string(body)
			lastBody.Store(&s)
			n := count.Add(1)
			if n <= 1 {
				w.WriteHeader(503)
				return
			}
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "1", "--retry-unsafe", "--retry-delay", "0.01",
			"-d", "test-body")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
		if *lastBody.Load() != "test-body" {
			t.Fatalf("body not replayed correctly: %s", *lastBody.Load())
		}
	})

	t.Run("unsafe POST is not retried by default", func(t *testing.T) {
		t.Parallel()
		var requests, mutations atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			mutations.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "2", "--retry-delay", "0.01", "-d", "create")
		assertExitCode(t, 5, res)
		if requests.Load() != 1 || mutations.Load() != 1 {
			t.Fatalf("requests = %d, mutations = %d; want one each", requests.Load(), mutations.Load())
		}
	})

	t.Run("unsafe POST retries with explicit opt-in", func(t *testing.T) {
		t.Parallel()
		var requests, mutations atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			mutations.Add(1)
			if requests.Load() == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			io.WriteString(w, "retried")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "1", "--retry-unsafe", "--retry-delay", "0.01", "-d", "create")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "retried")
		if requests.Load() != 2 || mutations.Load() != 2 {
			t.Fatalf("requests = %d, mutations = %d; want two each", requests.Load(), mutations.Load())
		}
	})

	t.Run("retry silent", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			n := count.Add(1)
			if n <= 1 {
				w.WriteHeader(503)
				return
			}
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "1", "--retry-delay", "0.01", "-s")
		assertExitCode(t, 0, res)
		assertBufEmpty(t, res.stderr)
		assertBufEquals(t, res.stdout, "ok")
	})

	t.Run("retry verbose", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			n := count.Add(1)
			if n <= 1 {
				w.WriteHeader(503)
				return
			}
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "1", "--retry-delay", "0.01", "-v")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "retry")
		assertBufNotContains(t, res.stderr, "* retry")
		assertBufContains(t, res.stderr, "200 OK")
		assertBufEquals(t, res.stdout, "ok")
	})

	t.Run("retry verbose vv", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			n := count.Add(1)
			if n <= 1 {
				w.WriteHeader(503)
				return
			}
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "1", "--retry-delay", "0.01", "-vv")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "* retry")
		assertBufContains(t, res.stderr, "> GET / HTTP/1.1")
		assertBufContains(t, res.stderr, "< HTTP/1.1 200 OK")
		assertBufEquals(t, res.stdout, "ok")
	})

	t.Run("no retry on redirect limit exceeded", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			// Always redirect to self.
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "2", "--retry-delay", "0.01", "--redirects", "1")
		assertExitCode(t, 1, res)
		assertBufNotContains(t, res.stderr, "retry")
		assertBufContains(t, res.stderr, "exceeded maximum number of redirects")
	})

	t.Run("retry 0 no retry", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			w.WriteHeader(503)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--retry", "0", "--retry-delay", "0.01")
		assertExitCode(t, 5, res)
		if count.Load() != 1 {
			t.Fatalf("expected 1 request, got %d", count.Load())
		}
	})

	t.Run("sniff json without content-type", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			// Deliberately omit Content-Type header.
			w.Header().Del("Content-Type")
			w.WriteHeader(200)
			io.WriteString(w, `{"key":"value"}`)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--format", "on")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "\"key\"")
		assertBufContains(t, res.stdout, "\"value\"")
	})

	t.Run("sniff xml without content-type", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Del("Content-Type")
			w.WriteHeader(200)
			io.WriteString(w, `<?xml version="1.0"?><root><item>hello</item></root>`)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--format", "on")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "<root>")
		assertBufContains(t, res.stdout, "hello")
	})

	t.Run("sniff html without content-type", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Del("Content-Type")
			w.WriteHeader(200)
			io.WriteString(w, `<!doctype html><html><body>hello</body></html>`)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--format", "on")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "hello")
	})

	t.Run("no sniff plain text without content-type", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Del("Content-Type")
			w.WriteHeader(200)
			io.WriteString(w, "just plain text")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--format", "on")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "just plain text")
	})

	t.Run("websocket echo with data flag", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			// Read one message, echo it, then close.
			typ, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			conn.Write(r.Context(), typ, data)
			conn.Close(websocket.StatusNormalClosure, "done")
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		res := runFetch(t, fetchPath, wsURL, "-d", "hello", "--no-pager")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "hello")
	})

	t.Run("websocket scheme auto-detection", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			conn.Write(r.Context(), websocket.MessageText, []byte("pong"))
			conn.Close(websocket.StatusNormalClosure, "done")
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		res := runFetch(t, fetchPath, wsURL, "--no-pager")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "pong")
	})

	t.Run("websocket exits when the peer closes and stdin is an idle pipe", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			conn.Write(r.Context(), websocket.MessageText, []byte("pong"))
			conn.Close(websocket.StatusNormalClosure, "done")
		})
		defer server.Close()

		// Keep the write end open, so stdin never reaches EOF.
		stdinReader, stdinWriter, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer stdinWriter.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		cmd := exec.CommandContext(ctx, fetchPath, wsURL)
		cmd.WaitDelay = time.Second
		cmd.Env = isolatedEnv(t, t.TempDir())
		cmd.Stdin = stdinReader
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		stdinReader.Close()
		err = cmd.Wait()
		if ctx.Err() != nil {
			t.Fatalf("fetch did not exit after the peer closed; stderr: %s", stderr.String())
		}
		if err != nil {
			t.Fatalf("fetch failed: %v; stderr: %s", err, stderr.String())
		}
		if !strings.Contains(stdout.String(), "pong") {
			t.Fatalf("stdout = %q, want pong", stdout.String())
		}
	})

	t.Run("websocket verbose shows upgrade", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			conn.Write(r.Context(), websocket.MessageText, []byte("hi"))
			conn.Close(websocket.StatusNormalClosure, "done")
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		res := runFetch(t, fetchPath, "-vv", wsURL, "--no-pager")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "101")
	})

	t.Run("websocket json formatting", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			conn.Write(r.Context(), websocket.MessageText, []byte(`{"key":"value"}`))
			conn.Close(websocket.StatusNormalClosure, "done")
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		res := runFetch(t, fetchPath, wsURL, "--format", "on", "--color", "off", "--no-pager")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, `{ "key": "value" }`)
	})

	t.Run("websocket piped stdin", func(t *testing.T) {
		t.Parallel()
		var echoed atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			for {
				typ, data, err := conn.Read(r.Context())
				if err != nil {
					return
				}
				conn.Write(r.Context(), typ, data)
				if echoed.Add(1) == 2 {
					conn.Close(websocket.StatusNormalClosure, "done")
					return
				}
			}
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		res := runFetchStdin(t, "line1\nline2\n", fetchPath, wsURL, "--no-pager")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "line1")
		assertBufContains(t, res.stdout, "line2")
	})

	t.Run("websocket initial message from stdin keeps the session open", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			// Read control frames, so that a close from fetch ends the session.
			ctx := conn.CloseRead(r.Context())
			// fetch closes about one second after the EOF of piped messages.
			// The EOF of an initial message must not have this effect.
			select {
			case <-time.After(2500 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			conn.Write(ctx, websocket.MessageText, append([]byte("late reply to "), data...))
			conn.Close(websocket.StatusNormalClosure, "done")
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		res := runFetchStdin(t, "subscribe", fetchPath, wsURL, "-d", "@-")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "late reply to subscribe\n")
	})

	t.Run("websocket auth header sent", func(t *testing.T) {
		t.Parallel()
		var gotAuth atomic.Pointer[string]
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			gotAuth.Store(&auth)
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			conn.Write(r.Context(), websocket.MessageText, []byte("authed"))
			conn.Close(websocket.StatusNormalClosure, "done")
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		res := runFetch(t, fetchPath, wsURL, "--bearer", "mytoken", "--no-pager")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "authed")
		auth := gotAuth.Load()
		if auth == nil || *auth != "Bearer mytoken" {
			t.Fatalf("expected auth header 'Bearer mytoken', got %v", auth)
		}
	})

	t.Run("websocket session cookies persist", func(t *testing.T) {
		t.Parallel()
		sessDir := t.TempDir()
		sessEnv := []string{"FETCH_INTERNAL_SESSIONS_DIR=" + sessDir}
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/set" {
				http.SetCookie(w, &http.Cookie{Name: "ws-session", Value: "ready", Path: "/"})
			} else if r.URL.Path == "/check" {
				cookie, err := r.Cookie("ws-session")
				if err != nil || cookie.Value != "ready" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
			}
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			conn.Write(r.Context(), websocket.MessageText, []byte("ok"))
			conn.Close(websocket.StatusNormalClosure, "done")
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		res := runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, wsURL+"/set", "--session", "ws-session", "--no-pager")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "ok")
		res = runFetchOpts(t, fetchPath, fetchOpts{env: sessEnv}, wsURL+"/check", "--session", "ws-session", "--no-pager")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stdout, "ok")
	})

	t.Run("websocket exclusive with grpc", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--grpc", "ws://localhost:1234")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "cannot be used together")
	})

	t.Run("websocket non-GET method warns", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			conn.Write(r.Context(), websocket.MessageText, []byte("ok"))
			conn.Close(websocket.StatusNormalClosure, "done")
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		res := runFetch(t, fetchPath, "-X", "POST", wsURL, "--no-pager")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "ignoring method POST")
		assertBufContains(t, res.stdout, "ok")
	})

	t.Run("websocket dry-run", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--dry-run", "ws://localhost:1234/chat")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "GET")
		assertBufContains(t, res.stderr, "/chat")
	})

	t.Run("websocket dry-run non-GET shows effective GET", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--dry-run", "-X", "POST", "ws://localhost:1234/chat")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "ignoring method POST")
		assertBufContains(t, res.stderr, "GET /chat")
		assertBufNotContains(t, res.stderr, "POST /chat")
	})

	t.Run("webtransport dry-run uses effective CONNECT method", func(t *testing.T) {
		t.Parallel()
		configHome := t.TempDir()
		for _, test := range []struct {
			name string
			args []string
			body bool
		}{
			{name: "default", args: []string{"--webtransport", "--dry-run", "https://example.com/path"}},
			{name: "body-inferred POST", args: []string{"--webtransport", "--dry-run", "-d", "payload", "https://example.com/path"}, body: true},
			{name: "explicit POST", args: []string{"--webtransport", "--dry-run", "-X", "POST", "https://example.com/path"}},
		} {
			t.Run(test.name, func(t *testing.T) {
				res := runFetchOpts(t, fetchPath, fetchOpts{env: []string{
					"HOME=" + configHome,
					"XDG_CONFIG_HOME=" + filepath.Join(configHome, "config"),
					"HTTP_PROXY=", "http_proxy=", "HTTPS_PROXY=", "https_proxy=",
					"ALL_PROXY=", "all_proxy=", "NO_PROXY=*", "no_proxy=*",
				}}, test.args...)
				assertExitCode(t, 0, res)
				assertBufContains(t, res.stderr, "CONNECT /path HTTP/3.0")
				assertBufNotContains(t, res.stderr, "GET /path")
				assertBufNotContains(t, res.stderr, "POST /path")
				if test.body {
					assertBufContains(t, res.stderr, "payload")
				}
				if test.name == "explicit POST" {
					assertBufContains(t, res.stderr, "ignoring method POST")
				}
			})
		}
	})

	t.Run("websocket ctrl-c exits", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("signal test not supported on Windows")
		}

		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			conn.Write(r.Context(), websocket.MessageText, []byte("hello"))
			// Keep connection open until client disconnects.
			<-r.Context().Done()
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		var stdout, stderr syncBuffer
		cmd := exec.Command(fetchPath, wsURL, "--no-pager")
		cmd.WaitDelay = time.Second
		cmd.Env = isolatedEnv(t, t.TempDir())
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("failed to start: %v", err)
		}

		// Wait for the message to appear in stdout.
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(stdout.String(), "hello") {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !strings.Contains(stdout.String(), "hello") {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("timed out waiting for WebSocket message (stderr=%q)", stderr.String())
		}

		// Send SIGINT and verify process exits promptly.
		cmd.Process.Signal(syscall.SIGINT)
		done := make(chan error, 1)
		go func() {
			done <- cmd.Wait()
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("Ctrl-C exited successfully; want status 130")
			}
			exitErr, ok := errors.AsType[*exec.ExitError](err)
			if !ok {
				t.Fatalf("Ctrl-C error = %v; want exit status 130 (stderr=%q)", err, stderr.String())
			}
			if exitErr.ExitCode() != 130 {
				t.Fatalf("Ctrl-C exit code = %d; want 130 (stderr=%q)", exitErr.ExitCode(), stderr.String())
			}
		case <-time.After(15 * time.Second):
			cmd.Process.Kill()
			<-done
			t.Fatalf("process did not exit after SIGINT (stderr=%q)", stderr.String())
		}
	})

	t.Run("retry within shared timeout", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, _ *http.Request) {
			n := count.Add(1)
			if n <= 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			io.WriteString(w, "ok")
		})
		defer server.Close()

		// Allow preparation and scheduling on Windows CI to fit comfortably
		// inside this successful-retry budget. Retry budget unit tests verify
		// shared-deadline exhaustion separately.
		res := runFetch(t, fetchPath, server.URL, "--retry", "1", "--retry-delay", "0.01", "--timeout", "10")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
		assertBufContains(t, res.stderr, "retry: attempt 2/2")
		if count.Load() != 2 {
			t.Fatalf("expected 2 requests, got %d", count.Load())
		}
	})

	t.Run("timing waterfall", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "hello")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--timing")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "hello")
		// Don't assert specific phases (TCP, TTFB) — on fast local
		// connections they can be 0-duration and omitted.
		assertBufContains(t, res.stderr, "Total")
		assertBufContains(t, res.stderr, "█")
		assertBufContains(t, res.stderr, "─")
	})

	t.Run("timing waterfall short flag", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "hello")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "-T")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "hello")
		assertBufContains(t, res.stderr, "Total")
		assertBufContains(t, res.stderr, "█")
	})

	t.Run("timing waterfall without debug text", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "hello")
		})
		defer server.Close()

		// --timing alone should NOT produce -vvv inline debug text.
		res := runFetch(t, fetchPath, server.URL, "--timing")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "Total")
		assertBufNotContains(t, res.stderr, "* TCP:")
		assertBufNotContains(t, res.stderr, "* TTFB:")
	})

	t.Run("timing waterfall with debug", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "hello")
		})
		defer server.Close()

		// --timing -vvv should produce both inline debug text AND waterfall.
		res := runFetch(t, fetchPath, server.URL, "--timing", "-vvv")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "* TCP:")
		assertBufContains(t, res.stderr, "* TTFB:")
		assertBufContains(t, res.stderr, "Total")
		assertBufContains(t, res.stderr, "█")
	})

	t.Run("timing waterfall HEAD request", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--timing", "-m", "HEAD")
		assertExitCode(t, 0, res)
		assertBufEmpty(t, res.stdout)
		assertBufContains(t, res.stderr, "Total")
		// No Body phase for HEAD requests.
		assertBufNotContains(t, res.stderr, "Body")
	})

	t.Run("timing waterfall with retry", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int64
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			n := count.Add(1)
			if n <= 1 {
				w.WriteHeader(503)
				return
			}
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, server.URL, "--timing", "--retry", "1", "--retry-delay", "0.01")
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
		assertBufContains(t, res.stderr, "Total")
		assertBufContains(t, res.stderr, "█")
	})

	t.Run("timing waterfall websocket warning", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			conn.Write(r.Context(), websocket.MessageText, []byte("ok"))
			conn.Close(websocket.StatusNormalClosure, "done")
		})
		defer server.Close()

		wsURL := strings.Replace(server.URL, "http://", "ws://", 1)
		res := runFetch(t, fetchPath, wsURL, "--timing", "--no-pager")
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "--timing is not supported for WebSocket")
	})

	t.Run("from-curl basic GET", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			io.WriteString(w, "hello from curl")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, "--from-curl", "curl "+server.URL)
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "hello from curl")
	})

	t.Run("from-curl proto restricts redirects", func(t *testing.T) {
		t.Parallel()
		var plainHits atomic.Int32
		plain := startServer(func(w http.ResponseWriter, r *http.Request) {
			plainHits.Add(1)
			io.WriteString(w, "plain")
		})
		defer plain.Close()
		secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL, http.StatusFound)
		}))
		defer secure.Close()

		res := runFetch(t, fetchPath, "--from-curl", "curl -k --proto =https -L "+secure.URL)
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "not permitted")
		if plainHits.Load() != 0 {
			t.Fatal("the redirect to http was followed")
		}
	})

	t.Run("from-curl without curl prefix", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			io.WriteString(w, "no prefix")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, "--from-curl", server.URL)
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "no prefix")
	})

	t.Run("from-curl POST with data", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" {
				w.WriteHeader(400)
				io.WriteString(w, "expected POST")
				return
			}
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(200)
			w.Write(body)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, "--from-curl", fmt.Sprintf(`curl -X POST -d "hello=world" %s`, server.URL))
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "hello=world")
	})

	t.Run("from-curl with headers", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			val := r.Header.Get("X-Custom")
			w.WriteHeader(200)
			io.WriteString(w, val)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, "--from-curl", fmt.Sprintf(`curl -H "X-Custom: test-value" %s`, server.URL))
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "test-value")
	})

	t.Run("from-curl with basic auth", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if auth == "" {
				w.WriteHeader(401)
				return
			}
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
			if err != nil {
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(200)
			w.Write(raw)
		})
		defer server.Close()

		res := runFetch(t, fetchPath, "--from-curl", fmt.Sprintf(`curl -u user:pass %s`, server.URL))
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "user:pass")
	})

	t.Run("from-curl with verbose", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Test-Header", "visible")
			w.WriteHeader(200)
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, "--from-curl", fmt.Sprintf(`curl -v %s`, server.URL))
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
		assertBufContains(t, res.stderr, "x-test-header")
	})

	t.Run("from-curl with retry", func(t *testing.T) {
		t.Parallel()
		var count atomic.Int32
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			if count.Add(1) < 2 {
				w.WriteHeader(503)
				return
			}
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, "--from-curl", fmt.Sprintf(`curl --retry 2 --retry-delay 0.01 %s`, server.URL))
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
	})

	t.Run("from-curl exclusive with URL", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--from-curl", "curl https://example.com", "https://other.com")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "cannot be used together")
	})

	t.Run("from-curl exclusive with method", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--from-curl", "curl https://example.com", "-m", "POST")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "cannot be used together")
	})

	t.Run("from-curl missing URL", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--from-curl", "curl -X POST")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "no URL provided")
	})

	t.Run("from-curl unknown flag", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--from-curl", "curl --unknown-flag https://example.com")
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "unsupported curl flag")
	})

	t.Run("from-curl with dry-run", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--dry-run", "--from-curl", `curl -X PUT -H "Content-Type: application/json" -d '{"key":"value"}' https://example.com`)
		assertExitCode(t, 0, res)
		assertBufContains(t, res.stderr, "PUT")
		assertBufContains(t, res.stderr, "example.com")
	})

	t.Run("from-curl proto restricts to https", func(t *testing.T) {
		t.Parallel()
		res := runFetch(t, fetchPath, "--from-curl", `curl --proto '=https' http://example.com`)
		assertExitCode(t, 1, res)
		assertBufContains(t, res.stderr, "not allowed by --proto")
	})

	t.Run("from-curl proto allows https", func(t *testing.T) {
		t.Parallel()
		server := startServer(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "ok")
		})
		defer server.Close()

		res := runFetch(t, fetchPath, "--from-curl", fmt.Sprintf(`curl --proto '=http,https' %s`, server.URL))
		assertExitCode(t, 0, res)
		assertBufEquals(t, res.stdout, "ok")
	})
}

type runResult struct {
	state  *os.ProcessState
	stderr *bytes.Buffer
	stdout *bytes.Buffer
}

type fetchOpts struct {
	stdin string
	dir   string
	env   []string
}

func runFetch(t *testing.T, path string, args ...string) runResult {
	return runFetchOpts(t, path, fetchOpts{}, args...)
}

func runFetchStdin(t *testing.T, input, path string, args ...string) runResult {
	return runFetchOpts(t, path, fetchOpts{stdin: input}, args...)
}

func runFetchOpts(t *testing.T, path string, opts fetchOpts, args ...string) runResult {
	t.Helper()

	env := isolatedEnv(t, t.TempDir(), opts.env...)
	deadline := time.Now().Add(2 * time.Second)
	delay := 10 * time.Millisecond
	for {
		var stderr, stdout = new(bytes.Buffer), new(bytes.Buffer)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.WaitDelay = time.Second
		if opts.stdin != "" {
			cmd.Stdin = strings.NewReader(opts.stdin)
		}
		if opts.dir != "" {
			cmd.Dir = opts.dir
		}
		cmd.Env = env
		cmd.Stderr = stderr
		cmd.Stdout = stdout
		err := cmd.Run()
		timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
		cancel()
		if err != nil {
			if isTextFileBusy(err) && time.Now().Before(deadline) {
				time.Sleep(delay)
				delay = min(delay*2, 100*time.Millisecond)
				continue
			}
			if timedOut {
				t.Fatalf("fetch command timed out: %v\nSTDOUT: %s\nSTDERR: %s", err, stdout.String(), stderr.String())
			}
			if _, ok := errors.AsType[*exec.ExitError](err); !ok {
				t.Fatalf("unexpected error running the fetch command: %s", err.Error())
			}
		}
		return runResult{
			state:  cmd.ProcessState,
			stderr: stderr,
			stdout: stdout,
		}
	}
}

func isolatedEnv(t *testing.T, root string, overrides ...string) []string {
	t.Helper()

	tmpDir := filepath.Join(root, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatalf("unable to create isolated temp dir: %v", err)
	}
	defaults := []string{
		"HOME=" + root,
		"USERPROFILE=" + root,
		"XDG_CONFIG_HOME=" + filepath.Join(root, "config"),
		"XDG_CACHE_HOME=" + filepath.Join(root, "cache"),
		"APPDATA=" + filepath.Join(root, "config"),
		"LOCALAPPDATA=" + filepath.Join(root, "cache"),
		"TMPDIR=" + tmpDir,
		"TMP=" + tmpDir,
		"TEMP=" + tmpDir,
		"HTTP_PROXY=",
		"http_proxy=",
		"HTTPS_PROXY=",
		"https_proxy=",
		"ALL_PROXY=",
		"all_proxy=",
		"NO_PROXY=*",
		"no_proxy=*",
	}
	allOverrides := append(defaults, overrides...)
	return mergeEnv(os.Environ(), allOverrides...)
}

func mergeEnv(base []string, overrides ...string) []string {
	env := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		key, _, _ := strings.Cut(kv, "=")
		replaced := false
		for _, ov := range overrides {
			ovKey, _, _ := strings.Cut(ov, "=")
			if strings.EqualFold(key, ovKey) {
				replaced = true
				break
			}
		}
		if !replaced {
			env = append(env, kv)
		}
	}
	// Deduplicate overrides, keeping the last value for any key (case-insensitive).
	for i, ov := range overrides {
		ovKey, _, _ := strings.Cut(ov, "=")
		later := false
		for j := i + 1; j < len(overrides); j++ {
			nextKey, _, _ := strings.Cut(overrides[j], "=")
			if strings.EqualFold(ovKey, nextKey) {
				later = true
				break
			}
		}
		if !later {
			env = append(env, ov)
		}
	}
	return env
}

func waitForUpdateDirCleanup(t *testing.T, dir string, timeout time.Duration) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for len(listFiles(t, dir)) > 1 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
}

func isTextFileBusy(err error) bool {
	return strings.Contains(err.Error(), "text file busy")
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("unable to open source file: %s", err.Error())
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		t.Fatalf("unable to stat source file: %s", err.Error())
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".fetch-copy-*")
	if err != nil {
		t.Fatalf("unable to create temporary destination file: %s", err.Error())
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(info.Mode()); err != nil {
		tmp.Close()
		t.Fatalf("unable to set destination file mode: %s", err.Error())
	}
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		t.Fatalf("unable to copy file: %s", err.Error())
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		t.Fatalf("unable to sync destination file: %s", err.Error())
	}
	if err := tmp.Close(); err != nil {
		t.Fatalf("unable to close destination file: %s", err.Error())
	}

	if err := os.Rename(tmpPath, dst); err != nil {
		t.Fatalf("unable to move destination file into place: %s", err.Error())
	}
}

func createTempFile(t *testing.T, data string) string {
	t.Helper()

	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatalf("unable to create temp file: %s", err.Error())
	}
	defer f.Close()

	_, err = io.Copy(f, strings.NewReader(data))
	if err != nil {
		t.Fatalf("unable to write data to temp file: %s", err.Error())
	}

	return f.Name()
}

func fetchExecutable(t *testing.T) string {
	t.Helper()

	if path := os.Getenv("FETCH_INTEGRATION_BINARY"); path != "" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("unable to stat prebuilt fetch binary: %s", err.Error())
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("prebuilt fetch binary is not a regular file: %s", path)
		}
		return path
	}

	return goBuild(t, t.TempDir())
}

func goBuild(t *testing.T, dir string) string {
	t.Helper()

	path := filepath.Join(dir, getExeName())
	workingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("unable to get current working directory: %s", err.Error())
	}
	mainPath := filepath.Dir(workingDir)

	cmd := exec.Command("go",
		"build",
		"-o", path,
		"-trimpath",
		"-ldflags=-s -w",
		mainPath,
	)
	stderr := new(bytes.Buffer)
	cmd.Stderr = stderr
	if err = cmd.Run(); err != nil {
		t.Fatalf("unable to build fetch binary: %s: %s", err.Error(), stderr.String())
	}

	return path
}

func getExeName() string {
	if runtime.GOOS == "windows" {
		return "fetch.exe"
	}
	return "fetch"
}

func getFetchVersion(t *testing.T, path string) string {
	t.Helper()

	res := runFetch(t, path, "--version")
	assertExitCode(t, 0, res)

	_, version, ok := strings.Cut(res.stdout.String(), " ")
	if !ok {
		t.Fatalf("unexpected version output: %s", res.stdout.String())
	}
	version = strings.TrimSpace(version)

	if !strings.HasPrefix(version, "v") {
		t.Fatalf("version doesn't start with a 'v': %s", version)
	}
	if count := strings.Count(version, "."); count < 2 {
		t.Fatalf("invalid version format: %s", version)
	}

	return version
}

func startServer(h http.HandlerFunc) *httptest.Server {
	return httptest.NewServer(h)
}

// startHTTP3Server serves h over HTTP/3 on a loopback address and returns its
// URL.
func startHTTP3Server(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	certServer := httptest.NewUnstartedServer(nil)
	certServer.StartTLS()
	tlsConfig := http3.ConfigureTLSConfig(certServer.TLS)
	certServer.Close()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{Handler: h, TLSConfig: tlsConfig}
	go func() { _ = server.Serve(conn) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = conn.Close()
	})
	return "https://" + conn.LocalAddr().String()
}

type reflectionGRPCServer struct {
	url        string
	caCertPath string
	cleanup    func()
}

func startReflectionGRPCServer(t *testing.T, useTLS, enableReflection bool) reflectionGRPCServer {
	t.Helper()

	return startGRPCServer(t, newReflectionGRPCHandler(t, enableReflection), useTLS)
}

func startGRPCServer(t *testing.T, handler http.Handler, useTLS bool) reflectionGRPCServer {
	t.Helper()

	server := httptest.NewUnstartedServer(handler)

	var caCertPath string
	var scheme string
	if useTLS {
		dir := t.TempDir()
		caCert, caKey := generateCACert(t)
		serverCert, serverKey := generateCert(t, caCert, caKey, "grpc-reflection")
		caCertPath = writeTempPEM(t, dir, "grpc-reflection-ca.crt", "CERTIFICATE", caCert.Raw)
		serverCertPath := writeTempPEM(t, dir, "grpc-reflection-server.crt", "CERTIFICATE", serverCert.Raw)
		serverKeyPath := writeTempPEM(t, dir, "grpc-reflection-server.key", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(serverKey))
		tlsCert, err := tls.LoadX509KeyPair(serverCertPath, serverKeyPath)
		if err != nil {
			t.Fatalf("LoadX509KeyPair: %v", err)
		}
		server.EnableHTTP2 = true
		server.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
		server.StartTLS()
		scheme = "https"
	} else {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		server.Config.Protocols = protocols
		server.Start()
		scheme = "http"
	}

	return reflectionGRPCServer{
		url:        scheme + "://" + server.Listener.Addr().String(),
		caCertPath: caCertPath,
		cleanup: func() {
			server.Close()
		},
	}
}

func writeHealthDescriptorSet(t *testing.T) string {
	t.Helper()

	fds := buildHealthDescriptorSet()
	data, err := protoMarshal.Marshal(fds)
	if err != nil {
		t.Fatalf("marshal descriptor set: %v", err)
	}

	path := filepath.Join(t.TempDir(), "grpc-health.pb")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write descriptor set: %v", err)
	}
	return path
}

func newReflectionGRPCHandler(t *testing.T, enableReflection bool) http.Handler {
	t.Helper()

	descriptorSet := buildHealthDescriptorSet()
	descriptorData, err := protoMarshal.Marshal(descriptorSet.File[0])
	if err != nil {
		t.Fatalf("marshal descriptor: %v", err)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc+proto")

		switch r.URL.Path {
		case "/grpc.health.v1.Health/Check":
			writeGRPCFrameResponse(w, buildHealthCheckResponse())
		case "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo":
			if !enableReflection {
				writeGRPCErrorResponse(w, "12", "reflection disabled")
				return
			}
			payload, ok := readSingleGRPCFrame(t, r.Body)
			if !ok {
				writeGRPCErrorResponse(w, "3", "invalid reflection request")
				return
			}
			resp, err := buildReflectionResponse(payload, descriptorData)
			if err != nil {
				writeGRPCErrorResponse(w, "5", err.Error())
				return
			}
			writeGRPCFrameResponse(w, resp)
		default:
			writeGRPCErrorResponse(w, "12", "unimplemented")
		}
	})
}

// newSingleFileReflectionHandler serves test.Echo, which returns the request
// message, and v1alpha reflection that returns only the requested file. If
// replyType is set, Send replaces the type name of the payload with it.
func newSingleFileReflectionHandler(t *testing.T, replyType ...string) http.Handler {
	t.Helper()

	stringType := descriptorpb.FieldDescriptorProto_TYPE_STRING
	bytesType := descriptorpb.FieldDescriptorProto_TYPE_BYTES
	messageType := descriptorpb.FieldDescriptorProto_TYPE_MESSAGE
	files := make(map[string][]byte)
	for _, fd := range []*descriptorpb.FileDescriptorProto{
		{
			Name: ptr("echo.proto"), Package: ptr("test"), Syntax: ptr("proto3"),
			Dependency: []string{"google/protobuf/any.proto", "item.proto"},
			MessageType: []*descriptorpb.DescriptorProto{{
				Name: ptr("Message"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{Name: ptr("payload"), Number: ptr(int32(1)), Type: &messageType, TypeName: ptr(".google.protobuf.Any")},
					{Name: ptr("item"), Number: ptr(int32(2)), Type: &messageType, TypeName: ptr(".test.Item")},
				},
			}},
			Service: []*descriptorpb.ServiceDescriptorProto{{
				Name:   ptr("Echo"),
				Method: []*descriptorpb.MethodDescriptorProto{{Name: ptr("Send"), InputType: ptr(".test.Message"), OutputType: ptr(".test.Message")}},
			}},
		},
		{
			Name: ptr("item.proto"), Package: ptr("test"), Syntax: ptr("proto3"),
			MessageType: []*descriptorpb.DescriptorProto{{
				Name:  ptr("Item"),
				Field: []*descriptorpb.FieldDescriptorProto{{Name: ptr("value"), Number: ptr(int32(1)), Type: &stringType}},
			}},
		},
		{
			Name: ptr("hidden.proto"), Package: ptr("test"), Syntax: ptr("proto3"),
			MessageType: []*descriptorpb.DescriptorProto{{
				Name:  ptr("Hidden"),
				Field: []*descriptorpb.FieldDescriptorProto{{Name: ptr("secret"), Number: ptr(int32(1)), Type: &stringType}},
			}},
		},
		{
			Name: ptr("google/protobuf/any.proto"), Package: ptr("google.protobuf"), Syntax: ptr("proto3"),
			MessageType: []*descriptorpb.DescriptorProto{{
				Name: ptr("Any"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{Name: ptr("type_url"), Number: ptr(int32(1)), Type: &stringType},
					{Name: ptr("value"), Number: ptr(int32(2)), Type: &bytesType},
				},
			}},
		},
	} {
		data, err := protoMarshal.Marshal(fd)
		if err != nil {
			t.Fatalf("marshal descriptor: %v", err)
		}
		files[fd.GetName()] = data
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc+proto")
		payload, ok := readSingleGRPCFrame(t, r.Body)
		if !ok {
			writeGRPCErrorResponse(w, "3", "invalid request")
			return
		}
		switch r.URL.Path {
		case "/test.Echo/Send":
			if len(replyType) > 0 {
				var item, message []byte
				item = protowire.AppendTag(item, 1, protowire.BytesType)
				item = protowire.AppendString(item, "type.googleapis.com/"+replyType[0])
				item = protowire.AppendTag(item, 2, protowire.BytesType)
				item = protowire.AppendString(item, "\n\x05hello")
				message = protowire.AppendTag(message, 1, protowire.BytesType)
				payload = protowire.AppendBytes(message, item)
			}
			writeGRPCFrameResponse(w, payload)
		case "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo":
			name := "echo.proto"
			if num, _, n := protowire.ConsumeTag(payload); num == 3 {
				name, _ = protowire.ConsumeString(payload[n:])
			} else if num == 4 {
				if symbol, _ := protowire.ConsumeString(payload[n:]); symbol == "test.Hidden" {
					name = "hidden.proto"
				}
			}
			data, ok := files[name]
			if !ok {
				writeGRPCErrorResponse(w, "5", "file not found")
				return
			}
			writeGRPCFrameResponse(w, buildReflectionDescriptorResponse(data))
		default:
			writeGRPCErrorResponse(w, "12", "unimplemented")
		}
	})
}

func buildHealthDescriptorSet() *descriptorpb.FileDescriptorSet {
	strType := descriptorpb.FieldDescriptorProto_TYPE_STRING
	enumType := descriptorpb.FieldDescriptorProto_TYPE_ENUM
	return &descriptorpb.FileDescriptorSet{
		File: []*descriptorpb.FileDescriptorProto{
			{
				Name:    ptr("grpc/health/v1/health.proto"),
				Package: ptr("grpc.health.v1"),
				Syntax:  ptr("proto3"),
				MessageType: []*descriptorpb.DescriptorProto{
					{
						Name: ptr("HealthCheckRequest"),
						Field: []*descriptorpb.FieldDescriptorProto{
							{
								Name:   ptr("service"),
								Number: ptr(int32(1)),
								Type:   &strType,
							},
						},
					},
					{
						Name: ptr("HealthCheckResponse"),
						Field: []*descriptorpb.FieldDescriptorProto{
							{
								Name:     ptr("status"),
								Number:   ptr(int32(1)),
								Type:     &enumType,
								TypeName: ptr(".grpc.health.v1.HealthCheckResponse.ServingStatus"),
							},
						},
						EnumType: []*descriptorpb.EnumDescriptorProto{
							{
								Name: ptr("ServingStatus"),
								Value: []*descriptorpb.EnumValueDescriptorProto{
									{Name: ptr("UNKNOWN"), Number: ptr(int32(0))},
									{Name: ptr("SERVING"), Number: ptr(int32(1))},
									{Name: ptr("NOT_SERVING"), Number: ptr(int32(2))},
									{Name: ptr("SERVICE_UNKNOWN"), Number: ptr(int32(3))},
								},
							},
						},
					},
				},
				Service: []*descriptorpb.ServiceDescriptorProto{
					{
						Name: ptr("Health"),
						Method: []*descriptorpb.MethodDescriptorProto{
							{
								Name:       ptr("Check"),
								InputType:  ptr(".grpc.health.v1.HealthCheckRequest"),
								OutputType: ptr(".grpc.health.v1.HealthCheckResponse"),
							},
						},
					},
				},
			},
		},
	}
}

func readSingleGRPCFrame(t *testing.T, body io.Reader) ([]byte, bool) {
	t.Helper()

	var header [5]byte
	if _, err := io.ReadFull(body, header[:]); err != nil {
		return nil, false
	}
	length := binary.BigEndian.Uint32(header[1:5])
	payload := make([]byte, length)
	if _, err := io.ReadFull(body, payload); err != nil {
		return nil, false
	}
	return payload, true
}

func buildHealthCheckResponse() []byte {
	var data []byte
	data = protowire.AppendTag(data, 1, protowire.VarintType)
	data = protowire.AppendVarint(data, 1)
	return data
}

func buildReflectionResponse(req []byte, descriptor []byte) ([]byte, error) {
	for len(req) > 0 {
		num, typ, n := protowire.ConsumeTag(req)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		req = req[n:]
		switch {
		case num == 7 && typ == protowire.BytesType:
			_, m := protowire.ConsumeString(req)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			return buildReflectionListResponse("grpc.health.v1.Health"), nil
		case num == 4 && typ == protowire.BytesType:
			symbol, m := protowire.ConsumeString(req)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			switch symbol {
			case "grpc.health.v1.Health",
				"grpc.health.v1.Health.Check",
				"grpc.health.v1.HealthCheckRequest",
				"grpc.health.v1.HealthCheckResponse":
				return buildReflectionDescriptorResponse(descriptor), nil
			default:
				return nil, fmt.Errorf("symbol not found: %s", symbol)
			}
		default:
			m := protowire.ConsumeFieldValue(num, typ, req)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			req = req[m:]
		}
	}
	return nil, errors.New("unsupported reflection request")
}

func buildReflectionListResponse(names ...string) []byte {
	var list []byte
	for _, name := range names {
		var service []byte
		service = protowire.AppendTag(service, 1, protowire.BytesType)
		service = protowire.AppendString(service, name)
		list = protowire.AppendTag(list, 1, protowire.BytesType)
		list = protowire.AppendBytes(list, service)
	}

	var resp []byte
	resp = protowire.AppendTag(resp, 6, protowire.BytesType)
	resp = protowire.AppendBytes(resp, list)
	return resp
}

func buildReflectionDescriptorResponse(descriptor []byte) []byte {
	var fdResp []byte
	fdResp = protowire.AppendTag(fdResp, 1, protowire.BytesType)
	fdResp = protowire.AppendBytes(fdResp, descriptor)

	var resp []byte
	resp = protowire.AppendTag(resp, 4, protowire.BytesType)
	resp = protowire.AppendBytes(resp, fdResp)
	return resp
}

func writeGRPCFrameResponse(w http.ResponseWriter, payload []byte) {
	frame := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[5:], payload)
	w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
	w.WriteHeader(http.StatusOK)
	w.Write(frame)
}

func writeGRPCErrorResponse(w http.ResponseWriter, status, message string) {
	w.Header().Set("Grpc-Status", status)
	w.Header().Set("Grpc-Message", message)
	w.WriteHeader(http.StatusOK)
}

func startUnixServer(path string, h http.HandlerFunc) (*httptest.Server, error) {
	server := httptest.NewUnstartedServer(h)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	server.Listener = l
	server.Start()
	return server, nil
}

func listFiles(t *testing.T, dir string) []string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("unexpected error reading directory: %s", err.Error())
	}

	out := make([]string, len(entries))
	for i, entry := range entries {
		out[i] = entry.Name()
	}
	return out
}

func getModTime(t *testing.T, path string) time.Time {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("unable to get file info: %s", err.Error())
	}
	return info.ModTime()
}

func getOptionalModTime(t *testing.T, path string) *time.Time {
	t.Helper()

	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("unable to get file info: %s", err.Error())
	}
	mt := info.ModTime()
	return &mt
}

func ptr[T any](v T) *T {
	return &v
}

func assertExitCode(t *testing.T, exp int, res runResult) {
	t.Helper()

	exitCode := res.state.ExitCode()
	if exp != exitCode {
		fmt.Printf("STDERR: %s\n", res.stderr.String())
		fmt.Printf("STDOUT: %s\n", res.stdout.String())
		t.Fatalf("unexpected exit code: %d", exitCode)
	}
}

func assertBufEmpty(t *testing.T, buf *bytes.Buffer) {
	t.Helper()

	if buf.Len() != 0 {
		t.Fatalf("unexpected data in buffer: %s", buf.String())
	}
}

func assertBufNotEmpty(t *testing.T, buf *bytes.Buffer) {
	t.Helper()

	if buf.Len() == 0 {
		t.Fatal("unexpected empty buffer")
	}
}

func assertBufContains(t *testing.T, buf *bytes.Buffer, s string) {
	t.Helper()

	if !strings.Contains(buf.String(), s) {
		t.Fatalf("unexpected buffer: %s", buf.String())
	}
}

func assertBufNotContains(t *testing.T, buf *bytes.Buffer, s string) {
	t.Helper()

	if strings.Contains(buf.String(), s) {
		t.Fatalf("unexpected buffer: %s", buf.String())
	}
}

func assertBufEquals(t *testing.T, buf *bytes.Buffer, s string) {
	t.Helper()

	if buf.String() != s {
		t.Fatalf("unexpected buffer: %s", buf.String())
	}
}

// syncBuffer is a thread-safe wrapper around bytes.Buffer.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// generateCACert generates a self-signed CA certificate for testing.
func generateCACert(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()

	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("unable to generate CA key: %s", err.Error())
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caCertDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("unable to create CA cert: %s", err.Error())
	}

	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		t.Fatalf("unable to parse CA cert: %s", err.Error())
	}

	return caCert, caKey
}

// generateCert generates a certificate signed by the provided CA.
func generateCert(t *testing.T, caCert *x509.Certificate, caKey *rsa.PrivateKey, name string) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("unable to generate %s key: %s", name, err.Error())
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("unable to create %s cert: %s", name, err.Error())
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("unable to parse %s cert: %s", name, err.Error())
	}

	return cert, key
}

// writeTempPEM writes a PEM-encoded file to the temp directory.
func writeTempPEM(t *testing.T, dir, name, blockType string, data []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)
	block := &pem.Block{Type: blockType, Bytes: data}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatalf("unable to write %s: %s", name, err.Error())
	}
	return path
}

// startMTLSServer starts an HTTPS server that requires client certificates.
func startMTLSServer(t *testing.T, certPath, keyPath, caCertPath string) *httptest.Server {
	t.Helper()

	// Load server cert.
	serverCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("unable to load server cert: %s", err.Error())
	}

	// Load CA cert for client verification.
	caCertPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		t.Fatalf("unable to read CA cert: %s", err.Error())
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caCertPEM) {
		t.Fatal("unable to add CA cert to pool")
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "mtls-success")
	}))

	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	server.StartTLS()
	return server
}

// parseDigestAuthParams parses the parameters from a Digest Authorization header.
func parseDigestAuthParams(s string) map[string]string {
	params := make(map[string]string)
	for len(s) > 0 {
		s = strings.TrimSpace(s)
		if s == "" {
			break
		}
		key, rest, ok := strings.Cut(s, "=")
		if !ok {
			break
		}
		key = strings.TrimSpace(key)
		rest = strings.TrimSpace(rest)

		var value string
		if len(rest) > 0 && rest[0] == '"' {
			value, rest = parseDigestQuotedString(rest)
		} else {
			var val string
			val, rest, _ = strings.Cut(rest, ",")
			value = strings.TrimSpace(val)
		}
		params[strings.ToLower(key)] = value
		if len(rest) > 0 && rest[0] == ',' {
			rest = rest[1:]
		}
		s = rest
	}
	return params
}

func parseDigestQuotedString(s string) (string, string) {
	if len(s) == 0 || s[0] != '"' {
		return "", s
	}
	var b strings.Builder
	i := 1
	for i < len(s) {
		c := s[i]
		if c == '"' {
			i++
			break
		}
		if c == '\\' && i+1 < len(s) {
			b.WriteByte(s[i+1])
			i += 2
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), s[i:]
}

func hashMD5(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}
