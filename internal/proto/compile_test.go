package proto

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanfowler/fetch/internal/core"
)

var (
	fakeProtocOnce sync.Once
	fakeProtocDir  string
	fakeProtocPath string
	fakeProtocErr  error
	fakeProtocSkip string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if fakeProtocDir != "" {
		_ = os.RemoveAll(fakeProtocDir)
	}
	os.Exit(code)
}

func TestCompileProtosSuccess(t *testing.T) {
	// Skip if protoc is not available.
	if _, err := exec.LookPath("protoc"); err != nil {
		t.Skip("protoc not found in PATH, skipping compile tests")
	}

	// Create a test proto file.
	tmpDir := t.TempDir()
	protoFile := filepath.Join(tmpDir, "test.proto")
	protoContent := `
syntax = "proto3";
package testcompile;

message TestRequest {
  int64 id = 1;
  string name = 2;
}

message TestResponse {
  bool success = 1;
  string message = 2;
}

service TestService {
  rpc GetTest(TestRequest) returns (TestResponse);
}
`
	if err := os.WriteFile(protoFile, []byte(protoContent), 0644); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	// Compile the proto.
	schema, err := CompileProtos([]string{protoFile}, nil)
	if err != nil {
		t.Fatalf("CompileProtos() error = %v", err)
	}

	// Verify messages were loaded.
	md, err := schema.FindMessage("testcompile.TestRequest")
	if err != nil {
		t.Errorf("FindMessage(TestRequest) error = %v", err)
	}
	if md == nil {
		t.Error("FindMessage(TestRequest) returned nil")
	}

	md, err = schema.FindMessage("testcompile.TestResponse")
	if err != nil {
		t.Errorf("FindMessage(TestResponse) error = %v", err)
	}
	if md == nil {
		t.Error("FindMessage(TestResponse) returned nil")
	}

	// Verify service was loaded.
	sd, err := schema.FindService("testcompile.TestService")
	if err != nil {
		t.Errorf("FindService() error = %v", err)
	}
	if sd == nil {
		t.Error("FindService() returned nil")
	}

	// Verify method was loaded.
	method, err := schema.FindMethod("testcompile.TestService/GetTest")
	if err != nil {
		t.Errorf("FindMethod() error = %v", err)
	}
	if method == nil {
		t.Error("FindMethod() returned nil")
	}
}

func TestCompileProtosWithImports(t *testing.T) {
	// Skip if protoc is not available.
	if _, err := exec.LookPath("protoc"); err != nil {
		t.Skip("protoc not found in PATH, skipping compile tests")
	}

	// Create a directory structure with imports.
	tmpDir := t.TempDir()
	commonDir := filepath.Join(tmpDir, "common")
	serviceDir := filepath.Join(tmpDir, "service")

	if err := os.MkdirAll(commonDir, 0755); err != nil {
		t.Fatalf("os.MkdirAll(common) error = %v", err)
	}
	if err := os.MkdirAll(serviceDir, 0755); err != nil {
		t.Fatalf("os.MkdirAll(service) error = %v", err)
	}

	// Create common proto.
	commonProto := filepath.Join(commonDir, "common.proto")
	commonContent := `
syntax = "proto3";
package common;

message Timestamp {
  int64 seconds = 1;
  int32 nanos = 2;
}
`
	if err := os.WriteFile(commonProto, []byte(commonContent), 0644); err != nil {
		t.Fatalf("os.WriteFile(common) error = %v", err)
	}

	// Create service proto that imports common.
	serviceProto := filepath.Join(serviceDir, "service.proto")
	serviceContent := `
syntax = "proto3";
package myservice;

import "common/common.proto";

message Event {
  string id = 1;
  common.Timestamp timestamp = 2;
}
`
	if err := os.WriteFile(serviceProto, []byte(serviceContent), 0644); err != nil {
		t.Fatalf("os.WriteFile(service) error = %v", err)
	}

	// Compile with import path.
	schema, err := CompileProtos([]string{serviceProto}, []string{tmpDir})
	if err != nil {
		t.Fatalf("CompileProtos() error = %v", err)
	}

	// Verify message was loaded.
	md, err := schema.FindMessage("myservice.Event")
	if err != nil {
		t.Errorf("FindMessage(Event) error = %v", err)
	}
	if md == nil {
		t.Error("FindMessage(Event) returned nil")
	}

	// Verify imported message is also available.
	md, err = schema.FindMessage("common.Timestamp")
	if err != nil {
		t.Errorf("FindMessage(Timestamp) error = %v", err)
	}
	if md == nil {
		t.Error("FindMessage(Timestamp) returned nil")
	}
}

func TestCompileProtosFileNotFound(t *testing.T) {
	// Skip if protoc is not available.
	if _, err := exec.LookPath("protoc"); err != nil {
		t.Skip("protoc not found in PATH, skipping compile tests")
	}

	_, err := CompileProtos([]string{"/nonexistent/path/to/file.proto"}, nil)
	if err == nil {
		t.Error("CompileProtos() expected error for nonexistent file")
	}
}

func TestCompileProtosInvalidSyntax(t *testing.T) {
	// Skip if protoc is not available.
	if _, err := exec.LookPath("protoc"); err != nil {
		t.Skip("protoc not found in PATH, skipping compile tests")
	}

	tmpDir := t.TempDir()
	protoFile := filepath.Join(tmpDir, "invalid.proto")

	// Write invalid proto syntax.
	invalidContent := `
this is not valid proto syntax!!!
message {
  broken = 1;
}
`
	if err := os.WriteFile(protoFile, []byte(invalidContent), 0644); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	_, err := CompileProtos([]string{protoFile}, nil)
	if err == nil {
		t.Error("CompileProtos() expected error for invalid proto syntax")
	}

	// Should be a ProtocError.
	protocErr, ok := err.(*ProtocError)
	if !ok {
		t.Errorf("expected ProtocError, got %T", err)
	}
	if protocErr != nil && protocErr.Message == "" {
		t.Error("ProtocError.Message should not be empty")
	}
}

func TestCompileProtosMultipleFiles(t *testing.T) {
	// Skip if protoc is not available.
	if _, err := exec.LookPath("protoc"); err != nil {
		t.Skip("protoc not found in PATH, skipping compile tests")
	}

	tmpDir := t.TempDir()

	// Create first proto file.
	proto1 := filepath.Join(tmpDir, "first.proto")
	proto1Content := `
syntax = "proto3";
package first;

message FirstMessage {
  string value = 1;
}
`
	if err := os.WriteFile(proto1, []byte(proto1Content), 0644); err != nil {
		t.Fatalf("os.WriteFile(first) error = %v", err)
	}

	// Create second proto file.
	proto2 := filepath.Join(tmpDir, "second.proto")
	proto2Content := `
syntax = "proto3";
package second;

message SecondMessage {
  int32 count = 1;
}
`
	if err := os.WriteFile(proto2, []byte(proto2Content), 0644); err != nil {
		t.Fatalf("os.WriteFile(second) error = %v", err)
	}

	// Compile both.
	schema, err := CompileProtos([]string{proto1, proto2}, nil)
	if err != nil {
		t.Fatalf("CompileProtos() error = %v", err)
	}

	// Verify both messages are available.
	md1, err := schema.FindMessage("first.FirstMessage")
	if err != nil {
		t.Errorf("FindMessage(FirstMessage) error = %v", err)
	}
	if md1 == nil {
		t.Error("FindMessage(FirstMessage) returned nil")
	}

	md2, err := schema.FindMessage("second.SecondMessage")
	if err != nil {
		t.Errorf("FindMessage(SecondMessage) error = %v", err)
	}
	if md2 == nil {
		t.Error("FindMessage(SecondMessage) returned nil")
	}
}

func TestCompileProtosRejectsFloodedOutput(t *testing.T) {
	buildFakeProtoc(t)
	for _, stream := range []string{"stdout", "stderr"} {
		t.Run(stream, func(t *testing.T) {
			t.Setenv("FETCH_FAKE_PROTOC_MODE", stream+"-flood")
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()

			_, err := CompileProtosWithContext(ctx, nil, nil)
			if err == nil || !strings.Contains(err.Error(), "output exceeded") {
				t.Fatalf("CompileProtosWithContext() error = %v, want bounded output error", err)
			}
		})
	}
}

func TestCompileProtosStartFailurePreservesCause(t *testing.T) {
	protocName := "protoc"
	if os.PathSeparator == '\\' {
		protocName += ".exe"
	}
	protocPath := filepath.Join(t.TempDir(), protocName)
	if err := os.WriteFile(protocPath, []byte("not a valid executable"), 0700); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	t.Setenv("PATH", filepath.Dir(protocPath))

	_, err := CompileProtosWithContext(t.Context(), nil, nil)
	if err == nil {
		t.Fatal("CompileProtosWithContext() succeeded with invalid protoc executable")
	}
	var protocErr *ProtocError
	if !errors.As(err, &protocErr) {
		t.Fatalf("CompileProtosWithContext() error = %T, want *ProtocError", err)
	}
	if protocErr.Err == nil {
		t.Fatal("ProtocError.Err is nil after cmd.Start() failure")
	}
	if !errors.Is(err, protocErr.Err) {
		t.Fatal("errors.Is(CompileProtosWithContext() error, ProtocError.Err) = false")
	}
}

func TestProtocOutputFailureProducersDoNotBlock(t *testing.T) {
	descriptorPath := filepath.Join(t.TempDir(), "descriptor.pb")
	if err := os.WriteFile(descriptorPath, nil, 0600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	if err := os.Truncate(descriptorPath, core.MaxProtobufDescriptorSetBytes+1); err != nil {
		t.Fatalf("os.Truncate() error = %v", err)
	}

	failures := make(chan protocOutputFailure, protocOutputFailureCapacity)
	var producers sync.WaitGroup
	producers.Add(3)

	monitorStop := make(chan struct{})
	monitorDone := make(chan struct{})
	go func() {
		defer producers.Done()
		monitorProtocDescriptorOutput(descriptorPath, monitorStop, monitorDone, failures)
	}()

	go func() {
		defer producers.Done()
		drainProtocOutput(strings.NewReader(strings.Repeat("x", int(core.MaxProtocOutputBytes)+1)), core.NewBoundedBuffer(core.MaxProtocOutputBytes, "stdout"), "stdout", make(chan struct{}), failures)
	}()
	go func() {
		defer producers.Done()
		drainProtocOutput(strings.NewReader(strings.Repeat("x", int(core.MaxProtocOutputBytes)+1)), core.NewBoundedBuffer(core.MaxProtocOutputBytes, "stderr"), "stderr", make(chan struct{}), failures)
	}()

	finished := make(chan struct{})
	go func() {
		producers.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("protoc output failure producer blocked")
	}

	if got := len(failures); got != 3 {
		t.Fatalf("reported output failures = %d, want 3", got)
	}
}

func TestCompileProtosRejectsOversizedGeneratedDescriptor(t *testing.T) {
	buildFakeProtoc(t)
	t.Setenv("FETCH_FAKE_PROTOC_MODE", "descriptor-flood-running")

	started := time.Now()
	_, err := CompileProtosWithContext(t.Context(), nil, nil)
	if err == nil || !errors.Is(err, core.ErrLimitExceeded) {
		t.Fatalf("CompileProtosWithContext() error = %v, want generated descriptor size limit", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("generated descriptor overflow was not detected while protoc was running: %s", elapsed)
	}
}

func TestCompileProtosStopsHangingProtoc(t *testing.T) {
	buildFakeProtoc(t)
	t.Setenv("FETCH_FAKE_PROTOC_MODE", "hang")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	started := time.Now()
	_, err := CompileProtosWithContext(ctx, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("CompileProtosWithContext() error = %v, want timeout", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CompileProtosWithContext() error = %v, want errors.Is(context.DeadlineExceeded)", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("hanging protoc was not terminated promptly: %s", elapsed)
	}
}

func TestCompileProtosPreservesCancellation(t *testing.T) {
	buildFakeProtoc(t)
	t.Setenv("FETCH_FAKE_PROTOC_MODE", "hang")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := CompileProtosWithContext(ctx, nil, nil)
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("CompileProtosWithContext() error = %v, want errors.Is(context.Canceled)", err)
	}
}

func TestCompileProtosContainsChildWithInheritedPipes(t *testing.T) {
	buildFakeProtoc(t)
	t.Setenv("FETCH_FAKE_PROTOC_MODE", "child-pipe")
	childPIDPath := filepath.Join(t.TempDir(), "child.pid")
	t.Setenv("FETCH_FAKE_PROTOC_CHILD_PID_FILE", childPIDPath)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := time.Now()
	if _, err := CompileProtosWithContext(ctx, nil, nil); err != nil {
		t.Fatalf("CompileProtosWithContext() error = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("CompileProtosWithContext() hung on inherited pipes: %s", elapsed)
	}

	pid := readChildPID(t, childPIDPath)
	assertProtocChildTerminated(t, pid)
}

func readChildPID(t *testing.T, path string) int {
	t.Helper()
	const waitTimeout = 5 * time.Second
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(waitTimeout)
	defer deadline.Stop()
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			var pid int
			if _, err := fmt.Sscanf(string(data), "%d", &pid); err == nil && pid > 0 {
				return pid
			}
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("fake protoc did not record child PID in %s within %s", path, waitTimeout)
			return 0
		}
	}
}

func buildFakeProtoc(t *testing.T) string {
	t.Helper()
	fakeProtocOnce.Do(func() {
		goTool, err := exec.LookPath("go")
		if err != nil {
			fakeProtocSkip = "go not found in PATH, skipping fake protoc test"
			return
		}
		dir, err := os.MkdirTemp("", "fetch-fake-protoc-*")
		if err != nil {
			fakeProtocErr = fmt.Errorf("create temp dir: %w", err)
			return
		}
		fakeProtocDir = dir
		source := filepath.Join(dir, "main.go")
		if err := os.WriteFile(source, []byte(fakeProtocSource), 0600); err != nil {
			fakeProtocErr = fmt.Errorf("write fake protoc: %w", err)
			return
		}
		helper := filepath.Join(dir, "protoc")
		if os.PathSeparator == '\\' {
			helper += ".exe"
		}
		cmd := exec.Command(goTool, "build", "-o", helper, "main.go")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GO111MODULE=off")
		if output, err := cmd.CombinedOutput(); err != nil {
			fakeProtocErr = fmt.Errorf("build fake protoc: %w\n%s", err, output)
			return
		}
		fakeProtocPath = helper
	})
	if fakeProtocSkip != "" {
		t.Skip(fakeProtocSkip)
	}
	if fakeProtocErr != nil {
		t.Fatal(fakeProtocErr)
	}
	t.Setenv("PATH", fakeProtocDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return fakeProtocPath
}

const fakeProtocSource = `package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

func descriptorPath() string {
	const prefix = "--descriptor_set_out="
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, prefix) {
			return strings.TrimPrefix(arg, prefix)
		}
	}
	return ""
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-child-pipe-worker" {
		for {
			time.Sleep(time.Hour)
		}
	}

	switch os.Getenv("FETCH_FAKE_PROTOC_MODE") {
	case "stdout-flood":
		_, _ = os.Stdout.Write([]byte(strings.Repeat("x", 1<<20)))
	case "stderr-flood":
		_, _ = os.Stderr.Write([]byte(strings.Repeat("x", 1<<20)))
	case "descriptor-flood":
		file, err := os.Create(descriptorPath())
		if err != nil {
			os.Exit(1)
		}
		_ = file.Truncate(64<<20 + 1)
		_ = file.Close()
	case "descriptor-flood-running":
		file, err := os.Create(descriptorPath())
		if err != nil {
			os.Exit(1)
		}
		_ = file.Truncate(64<<20 + 1)
		_ = file.Close()
		for {
			time.Sleep(time.Hour)
		}
	case "child-pipe":
		child := exec.Command(os.Args[0], "-child-pipe-worker")
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(1)
		}
		if path := os.Getenv("FETCH_FAKE_PROTOC_CHILD_PID_FILE"); path != "" {
			if err := os.WriteFile(path, []byte(fmt.Sprint(child.Process.Pid)), 0600); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
	case "hang":
		for {
			time.Sleep(time.Hour)
		}
	default:
		file, err := os.Create(descriptorPath())
		if err != nil {
			os.Exit(1)
		}
		_, _ = io.Copy(file, strings.NewReader(""))
		_ = file.Close()
	}
}
`

func TestProtocNotFoundError(t *testing.T) {
	err := &ProtocNotFoundError{}
	msg := err.Error()
	if msg == "" {
		t.Error("ProtocNotFoundError.Error() returned empty string")
	}
	if len(msg) < 10 {
		t.Error("ProtocNotFoundError.Error() message too short")
	}
}

func TestProtocError(t *testing.T) {
	cause := errors.New("test cause")
	err := &ProtocError{Message: "test error message", Err: cause}
	msg := err.Error()
	if msg == "" {
		t.Error("ProtocError.Error() returned empty string")
	}
	if msg != "protoc failed: test error message" {
		t.Errorf("ProtocError.Error() = %v, want 'protoc failed: test error message'", msg)
	}
	if !errors.Is(err, cause) {
		t.Error("errors.Is(ProtocError, cause) = false, want true")
	}
}

func TestCloseProtocOutputDrainsPipes(t *testing.T) {
	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrReader, stderrWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	const message = "file.proto:1:1: syntax error"
	if _, err := stderrWriter.WriteString(message); err != nil {
		t.Fatal(err)
	}
	_ = stdoutWriter.Close()
	_ = stderrWriter.Close()

	stderr := core.NewBoundedBuffer(core.MaxProtocOutputBytes, "protoc error output")
	stdoutDone, stderrDone := make(chan struct{}), make(chan struct{})
	failures := make(chan protocOutputFailure, protocOutputFailureCapacity)
	close(stdoutDone)
	go func() {
		// Start late, as a drain goroutine can on a busy machine.
		time.Sleep(50 * time.Millisecond)
		drainProtocOutput(stderrReader, stderr, "stderr", stderrDone, failures)
	}()
	closeProtocOutput(stdoutReader, stderrReader, stdoutDone, stderrDone)
	if got := string(stderr.Bytes()); got != message {
		t.Fatalf("stderr = %q, want %q", got, message)
	}
}
