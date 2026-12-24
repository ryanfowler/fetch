//go:build !windows

package integration_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReleaseInstallerInstallsVerifiedGoArtifactAtomically(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is required")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is required")
	}
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar is required")
	}

	tag := "v9.9.9"
	archiveName := fmt.Sprintf("fetch-%s-%s-%s.tar.gz", tag, runtime.GOOS, runtime.GOARCH)
	archive := installerTestArchive(t)
	digest := sha256.Sum256(archive)
	checksum := []byte(hex.EncodeToString(digest[:]) + "  " + archiveName + "\n")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch r.URL.Path {
		case "/latest":
			base := "http://" + r.Host
			body = installerReleaseJSON(tag,
				installerAsset{"fetch-" + tag + "-other-arch.tar.gz", base + "/other"},
				installerAsset{archiveName, base + "/archive"},
				installerAsset{archiveName + ".sha256", base + "/checksum"},
			)
		case "/archive":
			body = archive
		case "/checksum":
			body = checksum
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write(body)
	}))
	defer server.Close()

	root := filepath.Dir(filepath.Dir(mustInstallerCallerFile(t)))
	// The installer reads the release metadata with jq when it is available,
	// and with awk otherwise.
	for _, withJQ := range []bool{true, false} {
		t.Run(fmt.Sprintf("jq=%t", withJQ), func(t *testing.T) {
			testReleaseInstaller(t, root, server.URL, installerJQEnv(t, withJQ))
		})
	}
}

func testReleaseInstaller(t *testing.T, root, serverURL string, jqEnv []string) {
	installDir := filepath.Join(t.TempDir(), "bin")
	home := t.TempDir()
	newInstaller := func(ctx context.Context) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "sh", "-c", `umask 002; exec bash "$1"`, "sh", filepath.Join(root, "install.sh"))
		cmd.WaitDelay = time.Second
		cmd.Dir = root
		cmd.Env = isolatedEnv(t, home, append(jqEnv,
			"FETCH_INSTALL_API_URL="+serverURL+"/latest",
			"FETCH_INSTALL_ALLOW_HTTP=1",
			"FETCH_INSTALL_DIR="+installDir,
			"SHELL=/bin/sh",
		)...)
		return cmd
	}

	output, err := runInstaller(t, newInstaller)
	if err != nil {
		t.Fatalf("installer failed: %v\n%s", err, output)
	}
	installed, err := os.ReadFile(filepath.Join(installDir, "fetch"))
	if err != nil {
		t.Fatalf("read installed executable: %v", err)
	}
	if !bytes.Equal(installed, []byte("#!/bin/sh\nprintf 'fetch v9.9.9\\n'\n")) {
		t.Fatalf("installed executable differs from verified artifact: %q", installed)
	}

	info, err := os.Stat(installDir)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode&0022 != 0 {
		t.Fatalf("created install directory mode = %04o, want no group or other write permission", mode)
	}

	if err := os.Remove(filepath.Join(installDir, "fetch")); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(installDir, "fetch")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	output, err = runInstaller(t, newInstaller)
	if err == nil || !strings.Contains(string(output), "symlink target") {
		t.Fatalf("symlink target result = %v, output=%s", err, output)
	}
	data, readErr := os.ReadFile(outside)
	if readErr != nil || string(data) != "keep" {
		t.Fatalf("symlink target was modified: err=%v data=%q", readErr, data)
	}
}

type installerAsset struct{ name, url string }

// installerReleaseJSON returns release metadata with the field order and the
// nested objects of a GitHub API response, which is one line without spaces.
func installerReleaseJSON(tag string, assets ...installerAsset) []byte {
	const user = `{"login":"release[bot]","id":1,"type":"Bot","site_admin":false}`
	var list []string
	for _, asset := range assets {
		list = append(list, fmt.Sprintf(
			`{"url":"https://api.example/assets/1","id":1,"node_id":"A","name":%q,"label":"","uploader":%s,`+
				`"content_type":"application/gzip","state":"uploaded","size":1,"digest":"sha256:00","download_count":0,`+
				`"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","browser_download_url":%q}`,
			asset.name, user, asset.url))
	}
	return fmt.Appendf(nil,
		`{"url":"https://api.example/releases/1","id":1,"author":%s,"tag_name":%q,"name":%q,"draft":false,"assets":[%s],"body":"{notes}"}`,
		user, tag, tag, strings.Join(list, ","))
}

// installerJQEnv returns the environment that makes jq available to the
// installer, or that hides it even when it is in a system directory.
func installerJQEnv(t *testing.T, available bool) []string {
	t.Helper()
	const systemPath = "PATH=/usr/bin:/bin"
	if available {
		jq, err := exec.LookPath("jq")
		if err != nil {
			t.Skip("jq is not installed")
		}
		return []string{systemPath + ":" + filepath.Dir(jq)}
	}
	// Bash reads BASH_ENV before it runs a script.
	hideJQ := filepath.Join(t.TempDir(), "hide-jq.sh")
	script := `jq() { return 127; }
command() { if [ "${2:-}" = jq ]; then return 1; fi; builtin command "$@"; }
`
	if err := os.WriteFile(hideJQ, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{systemPath, "BASH_ENV=" + hideJQ}
}

func installerTestArchive(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tarWriter := tar.NewWriter(gz)
	payload := []byte("#!/bin/sh\nprintf 'fetch v9.9.9\\n'\n")
	if err := tarWriter.WriteHeader(&tar.Header{Name: "fetch", Mode: 0755, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func runInstaller(t *testing.T, buildCmd func(context.Context) *exec.Cmd) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return buildCmd(ctx).CombinedOutput()
}

func mustInstallerCallerFile(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(1)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return file
}
