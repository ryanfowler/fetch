package skill

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testBundle(t *testing.T) Bundle {
	t.Helper()
	bundle, err := NewBundle("vtest", []File{
		{Path: "SKILL.md", Data: []byte("# fetch\n")},
		{Path: "references/http.md", Data: []byte("http\n")},
		{Path: "evals/evals.json", Data: []byte(`{"evals":[]}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func runAction(t *testing.T, options Options, bundle Bundle) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	options.Stdout = &stdout
	options.Stderr = &stderr
	status, err := Execute(context.Background(), options, bundle)
	if err != nil {
		t.Fatalf("Execute() error = %v\nstderr=%s", err, stderr.String())
	}
	return status, stdout.String(), stderr.String()
}

func TestPrintIsExactlyTheEmbeddedSkill(t *testing.T) {
	bundle := testBundle(t)
	_, stdout, _ := runAction(t, Options{Print: true}, bundle)
	if stdout != "# fetch\n" {
		t.Fatalf("printed skill = %q", stdout)
	}
}

func TestInstallManifestAndUninstall(t *testing.T) {
	bundle := testBundle(t)
	root := t.TempDir()
	status, _, stderr := runAction(t, Options{InstallAgent: "agents", Scope: "project", ProjectDir: root}, bundle)
	if status != 0 || !strings.Contains(stderr, "Installed fetch skill") {
		t.Fatalf("install status=%d stderr=%q", status, stderr)
	}
	path := filepath.Join(root, ".agents", "skills", "fetch")
	metadataBytes, err := os.ReadFile(filepath.Join(path, metadataName))
	if err != nil {
		t.Fatal(err)
	}
	var metadata installationMetadata
	if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.FetchVersion != "vtest" || metadata.Files["SKILL.md"].Size != len("# fetch\n") {
		t.Fatalf("metadata = %+v", metadata)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() == metadataName {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			continue
		}
		if info.IsDir() {
			if info.Mode().Perm() != 0700 {
				t.Fatalf("%s mode = %o, want 700", entry.Name(), info.Mode().Perm())
			}
			continue
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("%s mode = %o, want 600", entry.Name(), info.Mode().Perm())
		}
	}

	status, _, _ = runAction(t, Options{UninstallAgent: "agents", Scope: "project", ProjectDir: root}, bundle)
	if status != 0 {
		t.Fatalf("uninstall status = %d", status)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("skill directory still exists, stat error = %v", err)
	}
}

func TestModifiedInstallationRequiresForce(t *testing.T) {
	bundle := testBundle(t)
	root := t.TempDir()
	runAction(t, Options{InstallAgent: "agents", Scope: "project", ProjectDir: root}, bundle)
	path := filepath.Join(root, ".agents", "skills", "fetch")
	if err := os.WriteFile(filepath.Join(path, "SKILL.md"), []byte("changed\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	status, err := Execute(context.Background(), Options{
		InstallAgent: "agents", Scope: "project", ProjectDir: root,
		Stdout: &bytes.Buffer{}, Stderr: &stderr,
	}, bundle)
	if err == nil || status == 0 || !strings.Contains(err.Error(), "use --force") {
		t.Fatalf("modified install status=%d err=%v stderr=%q", status, err, stderr.String())
	}
	if _, err := os.ReadFile(filepath.Join(path, "SKILL.md")); err != nil {
		t.Fatal(err)
	}
	_, _, forcedStderr := runAction(t, Options{InstallAgent: "agents", Scope: "project", ProjectDir: root, Force: true}, bundle)
	if !strings.Contains(forcedStderr, "Installed") {
		t.Fatalf("forced install output = %q", forcedStderr)
	}
}

// otherVersionBundle returns a bundle of another fetch version, with changed,
// added, and removed files.
func otherVersionBundle(t *testing.T) Bundle {
	t.Helper()
	bundle, err := NewBundle("vother", []File{
		{Path: "SKILL.md", Data: []byte("# fetch, other version\n")},
		{Path: "references/http.md", Data: []byte("http\n")},
		{Path: "guides/new.md", Data: []byte("new\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func TestInstallationFromAnotherVersionNeedsNoForce(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ".agents", "skills", "fetch")
	install := Options{InstallAgent: "agents", Scope: "project", ProjectDir: root}
	runAction(t, install, testBundle(t))

	other := otherVersionBundle(t)
	runAction(t, install, other)
	if state, err := stateOf(path, other); err != nil || state != stateCurrent {
		t.Fatalf("state after the update = %v, %v; want current", state, err)
	}
	if _, err := os.Lstat(filepath.Join(path, "evals")); !os.IsNotExist(err) {
		t.Fatalf("a directory of the old version remains, stat error = %v", err)
	}

	runAction(t, Options{UninstallAgent: "agents", Scope: "project", ProjectDir: root}, testBundle(t))
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("skill directory still exists, stat error = %v", err)
	}
}

func TestModifiedInstallationFromAnotherVersionRequiresForce(t *testing.T) {
	for name, modify := range map[string]func(path string) error{
		"edited file":  func(path string) error { return os.WriteFile(filepath.Join(path, "SKILL.md"), []byte("mine\n"), 0o600) },
		"added file":   func(path string) error { return os.WriteFile(filepath.Join(path, "mine.md"), []byte("mine\n"), 0o600) },
		"removed file": func(path string) error { return os.Remove(filepath.Join(path, "references", "http.md")) },
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, ".agents", "skills", "fetch")
			runAction(t, Options{InstallAgent: "agents", Scope: "project", ProjectDir: root}, testBundle(t))
			if err := modify(path); err != nil {
				t.Fatal(err)
			}
			for _, options := range []Options{{InstallAgent: "agents"}, {UninstallAgent: "agents"}} {
				options.Scope, options.ProjectDir = "project", root
				options.Stdout, options.Stderr = &bytes.Buffer{}, &bytes.Buffer{}
				if _, err := Execute(context.Background(), options, otherVersionBundle(t)); err == nil || !strings.Contains(err.Error(), "use --force") {
					t.Fatalf("error = %v, want one that requires --force", err)
				}
			}
		})
	}
}

func TestFileModeIsNotAModification(t *testing.T) {
	// A Git checkout of a project installation does not keep mode 0600.
	bundle := testBundle(t)
	root := t.TempDir()
	path := filepath.Join(root, ".agents", "skills", "fetch")
	runAction(t, Options{InstallAgent: "agents", Scope: "project", ProjectDir: root}, bundle)
	for _, name := range []string{"SKILL.md", metadataName} {
		if err := os.Chmod(filepath.Join(path, name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if state, err := stateOf(path, bundle); err != nil || state != stateCurrent {
		t.Fatalf("state = %v, %v; want current", state, err)
	}
	runAction(t, Options{UninstallAgent: "agents", Scope: "project", ProjectDir: root}, bundle)
}

func TestForgedEmptyManifestIsNotManaged(t *testing.T) {
	bundle := testBundle(t)
	root := t.TempDir()
	path := filepath.Join(root, ".agents", "skills", "fetch")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(installationMetadata{SkillVersion: SkillVersion, Files: map[string]fileRecord{}})
	if err := os.WriteFile(filepath.Join(path, metadataName), data, 0600); err != nil {
		t.Fatal(err)
	}
	status, err := Execute(context.Background(), Options{
		UninstallAgent: "agents", Scope: "project", ProjectDir: root,
		Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}, bundle)
	if err == nil || status == 0 || !strings.Contains(err.Error(), "modified") {
		t.Fatalf("forged uninstall status=%d err=%v", status, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestSymlinkedDestinationComponentIsRejected(t *testing.T) {
	bundle := testBundle(t)
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, ".agents")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	var stderr bytes.Buffer
	status, err := Execute(context.Background(), Options{
		InstallAgent: "agents", Scope: "project", ProjectDir: root,
		Stdout: &bytes.Buffer{}, Stderr: &stderr,
	}, bundle)
	if err == nil || status == 0 || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink install status=%d err=%v", status, err)
	}
	entries, _ := os.ReadDir(outside)
	if len(entries) != 0 {
		t.Fatalf("symlink target was modified: %v", entries)
	}
}

func TestDryRunDoesNotCreateLockOrDirectories(t *testing.T) {
	bundle := testBundle(t)
	root := t.TempDir()
	status, _, stderr := runAction(t, Options{InstallAgent: "all", Scope: "project", ProjectDir: root, DryRun: true}, bundle)
	if status != 0 || !strings.Contains(stderr, "no files were written") {
		t.Fatalf("dry-run status=%d stderr=%q", status, stderr)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("dry-run created entries: %v", entries)
	}
}

func TestLeftoverLockFileDoesNotBlockInstall(t *testing.T) {
	// A process that died during an install left its lock file behind.
	bundle := testBundle(t)
	root := t.TempDir()
	skills := filepath.Join(root, ".agents", "skills")
	if err := os.MkdirAll(skills, 0o700); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(skills, lockName)
	if err := os.WriteFile(lock, []byte("12345\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, _, stderr := runAction(t, Options{InstallAgent: "agents", Scope: "project", ProjectDir: root}, bundle)
	if status != 0 || !strings.Contains(stderr, "Installed fetch skill") {
		t.Fatalf("install status=%d stderr=%q", status, stderr)
	}
	if _, err := os.Lstat(lock); !os.IsNotExist(err) {
		t.Fatalf("lock file was not removed after the install: %v", err)
	}
}
