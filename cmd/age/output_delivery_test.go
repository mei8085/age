// Copyright 2026 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
)

// This file holds end-to-end integration tests for the delivery contract of a
// named output file during decryption ("age -d -o OUT INPUT").
//
// A consumer of a named output file treats that file as the complete, delivered
// plaintext. Because age decrypts and authenticates the payload as a STREAM of
// chunks, the already-authenticated prefix may have been written before a later
// chunk (or the final close) fails. A partial file is therefore not a valid
// delivery. The contract under test is:
//
//   - On success, OUT contains the exact full plaintext, including the empty
//     plaintext case.
//   - On an authentication failure or any output/write failure, a pre-existing
//     OUT must be left with its prior contents (never truncated or partially
//     overwritten), and when OUT did not exist no partial plaintext artifact may
//     be left behind. Sensitive material produced by the failed run is cleaned
//     up.
//
// These tests exercise the CLI as a black box through a freshly built binary, so
// they cover the full path from process start through the final output close.
// They deliberately do not require whole-file buffering on the library's
// streaming interface: the standard-output streaming semantics are tested
// separately and must keep working.

// streamChunkSize mirrors stream.ChunkSize (64 KiB). A plaintext spanning
// multiple chunks ensures decryption produces authenticated prefix chunks
// before reaching the final chunk, so a failure on the tail demonstrably happens
// after some plaintext has already been produced.
const streamChunkSize = 64 * 1024

// age binary build state, shared across all tests in this package so the CLI is
// compiled at most once per run.
var (
	ageBinaryOnce sync.Once
	ageBinaryPath string
	ageBinaryErr  error
)

type buildError struct {
	err error
	out []byte
}

func (e *buildError) Error() string {
	return "failed to build age test binary: " + e.err.Error() + ": " + string(e.out)
}

// ageBinary builds the age CLI once per test run into a private, deterministic
// temp directory and returns its path. A fixed name lets a fresh run clear a
// binary left behind by a previous run that was killed before cleanup, while
// keeping the build outside the module tree. The tests using it are not run in
// parallel, so a shared path is safe across subtests.
func ageBinary(t *testing.T) string {
	t.Helper()
	ageBinaryOnce.Do(func() {
		dir := filepath.Join(os.TempDir(), "age-integration-bin")
		if err := os.RemoveAll(dir); err != nil {
			ageBinaryErr = err
			return
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			ageBinaryErr = err
			return
		}
		bin := filepath.Join(dir, "age")
		cmd := exec.Command("go", "build", "-o", bin, ".")
		if out, err := cmd.CombinedOutput(); err != nil {
			ageBinaryErr = &buildError{err, out}
			return
		}
		ageBinaryPath = bin
	})
	if ageBinaryErr != nil {
		t.Fatal(ageBinaryErr)
	}
	return ageBinaryPath
}

// deliveryFixture holds the files needed to drive the CLI end to end.
type deliveryFixture struct {
	dir       string
	binary    string
	identity  *age.X25519Identity
	keyPath   string
	plaintext []byte
}

// newDeliveryFixture creates an isolated workspace with a fresh identity, a key
// file and a multi-chunk plaintext, and encrypts the plaintext to INPUT.
func newDeliveryFixture(t *testing.T, plaintext []byte) *deliveryFixture {
	t.Helper()

	if plaintext == nil {
		plaintext = bytes.Repeat([]byte("age-delivery\n"), streamChunkSize/len("age-delivery\n")*4)
	}

	f := &deliveryFixture{
		dir:       t.TempDir(),
		binary:    ageBinary(t),
		plaintext: plaintext,
	}

	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	f.identity = id
	f.keyPath = filepath.Join(f.dir, "key.txt")
	if err := os.WriteFile(f.keyPath, []byte(id.String()+"\n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	return f
}

// encrypt writes an age file at name containing plaintext.
func (f *deliveryFixture) encrypt(t *testing.T, name string, plaintext []byte) {
	t.Helper()
	out, err := os.Create(filepath.Join(f.dir, name))
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	defer out.Close()
	w, err := age.Encrypt(out, f.identity.Recipient())
	if err != nil {
		t.Fatalf("age.Encrypt: %v", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatalf("write plaintext: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close encrypted file: %v", err)
	}
}

// path joins a fixture-relative name to the workspace directory.
func (f *deliveryFixture) path(name string) string {
	return filepath.Join(f.dir, name)
}

// runAge executes the age CLI and returns the combined output and the error.
func (f *deliveryFixture) runAge(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command(f.binary, args...)
	cmd.Dir = f.dir
	out, err := cmd.CombinedOutput()
	return out, err
}

// runAgeStdout runs the CLI with stdout captured separately, for the streaming
// standard-output contract.
func (f *deliveryFixture) runAgeStdout(t *testing.T, args ...string) (stdout, stderr []byte, err error) {
	t.Helper()
	cmd := exec.Command(f.binary, args...)
	cmd.Dir = f.dir
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

// TestNamedOutputSuccessDeliversFullPlaintext is the happy path of the delivery
// contract: a successful run to a named file yields the exact full plaintext for
// both multi-chunk and empty payloads.
func TestNamedOutputSuccessDeliversFullPlaintext(t *testing.T) {
	t.Run("multi-chunk", func(t *testing.T) {
		f := newDeliveryFixture(t, nil)
		f.encrypt(t, "input.age", f.plaintext)
		out := f.path("plain.out")

		if _, err := f.runAge(t, "-d", "-i", f.keyPath, "-o", out, f.path("input.age")); err != nil {
			t.Fatalf("decrypt failed: %v", err)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatalf("read output: %v", err)
		}
		if !bytes.Equal(got, f.plaintext) {
			t.Fatalf("delivered plaintext mismatch: got %d bytes, want %d", len(got), len(f.plaintext))
		}
	})

	t.Run("empty plaintext", func(t *testing.T) {
		f := newDeliveryFixture(t, []byte{})
		f.encrypt(t, "empty.age", f.plaintext)
		out := f.path("empty.out")

		if _, err := f.runAge(t, "-d", "-i", f.keyPath, "-o", out, f.path("empty.age")); err != nil {
			t.Fatalf("decrypt failed: %v", err)
		}
		info, err := os.Stat(out)
		if err != nil {
			t.Fatalf("output was not created: %v", err)
		}
		if info.Size() != 0 {
			t.Fatalf("output size = %d, want 0", info.Size())
		}
	})
}

// TestNamedOutputAuthFailureLeavesNoArtifact covers authentication failures that
// are detected only after an authenticated prefix has been produced (the final
// STREAM chunk), plus a truncated payload. With no pre-existing output, the
// failed delivery must not leave a partial plaintext file behind.
func TestNamedOutputAuthFailureLeavesNoArtifact(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(t *testing.T, data []byte) []byte
		wantError string
	}{
		{
			name: "last chunk authentication failure",
			mutate: func(t *testing.T, data []byte) []byte {
				// Flipping a byte in the final chunk corrupts its ciphertext/tag
				// while leaving the header and all earlier chunks intact.
				data[len(data)-1] ^= 0xFF
				return data
			},
			wantError: "failed to decrypt and authenticate payload chunk",
		},
		{
			name: "truncated payload",
			mutate: func(t *testing.T, data []byte) []byte {
				// Drop part of the final chunk so decryption reaches an
				// unexpected EOF after streaming earlier chunks.
				return data[:len(data)-100]
			},
			wantError: "failed to decrypt and authenticate payload chunk",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeliveryFixture(t, nil)
			f.encrypt(t, "input.age", f.plaintext)

			encPath := f.path("input.age")
			data, err := os.ReadFile(encPath)
			if err != nil {
				t.Fatalf("read encrypted file: %v", err)
			}
			if err := os.WriteFile(encPath, tc.mutate(t, data), 0o600); err != nil {
				t.Fatalf("write mutated file: %v", err)
			}

			out := f.path("plain.out")
			output, err := f.runAge(t, "-d", "-i", f.keyPath, "-o", out, encPath)
			if err == nil {
				t.Fatal("decryption succeeded, want an authentication failure")
			}
			if !strings.Contains(string(output), tc.wantError) {
				t.Fatalf("stderr = %q, want substring %q", output, tc.wantError)
			}

			if _, err := os.Stat(out); !os.IsNotExist(err) {
				if err == nil {
					leftover, _ := os.ReadFile(out)
					t.Fatalf("partial plaintext artifact left behind: %d bytes; want no output file", len(leftover))
				}
				t.Fatalf("stat output: %v", err)
			}
		})
	}
}

// TestNamedOutputAuthFailurePreservesExistingOutput verifies that a pre-existing
// output file is never truncated or partially overwritten when decryption fails
// mid-stream. The prior file state must survive the failed delivery untouched.
func TestNamedOutputAuthFailurePreservesExistingOutput(t *testing.T) {
	f := newDeliveryFixture(t, nil)
	f.encrypt(t, "input.age", f.plaintext)

	encPath := f.path("input.age")
	data, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatalf("read encrypted file: %v", err)
	}
	data[len(data)-1] ^= 0xFF
	if err := os.WriteFile(encPath, data, 0o600); err != nil {
		t.Fatalf("write mutated file: %v", err)
	}

	out := f.path("existing.out")
	original := []byte("pre-existing output that must survive a failed delivery")
	if err := os.WriteFile(out, original, 0o600); err != nil {
		t.Fatalf("write existing output: %v", err)
	}
	origInfo, err := os.Stat(out)
	if err != nil {
		t.Fatalf("stat existing output: %v", err)
	}

	output, err := f.runAge(t, "-d", "-i", f.keyPath, "-o", out, encPath)
	if err == nil {
		t.Fatal("decryption succeeded, want an authentication failure")
	}
	if !strings.Contains(string(output), "failed to decrypt and authenticate payload chunk") {
		t.Fatalf("stderr = %q, want payload authentication error", output)
	}

	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output after failure: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("existing output was modified: got %d bytes %q, want original %d bytes",
			len(got), truncateForLog(got), len(original))
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatalf("stat output after failure: %v", err)
	}
	if info.Size() != origInfo.Size() || info.Mode() != origInfo.Mode() {
		t.Fatalf("output metadata changed: got size=%d mode=%v, want size=%d mode=%v",
			info.Size(), info.Mode(), origInfo.Size(), origInfo.Mode())
	}
}

// TestNamedOutputWriteFailureCleansUp covers an output-side failure rather than
// an authentication failure. /dev/full rejects every write with ENOSPC, so for
// a multi-chunk payload the failure is raised while streaming the already
// authenticated prefix, and for an empty payload it is raised by the final
// close/flush. In both cases the run must fail and must not leave any new
// sensitive plaintext artifact in the workspace.
func TestNamedOutputWriteFailureCleansUp(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/dev/full is only available on Linux")
	}
	const devFull = "/dev/full"
	if _, err := os.Stat(devFull); err != nil {
		t.Skipf("/dev/full not available: %v", err)
	}

	t.Run("multi-chunk write failure", func(t *testing.T) {
		f := newDeliveryFixture(t, nil)
		f.encrypt(t, "input.age", f.plaintext)
		before := workspaceFiles(t, f.dir)

		output, err := f.runAge(t, "-d", "-i", f.keyPath, "-o", devFull, f.path("input.age"))
		if err == nil {
			t.Fatal("decryption to /dev/full succeeded, want a write failure")
		}
		if !strings.Contains(string(output), "no space left on device") {
			t.Fatalf("stderr = %q, want ENOSPC write error", output)
		}
		// /dev/full holds no data; assert the run neither added a file nor
		// spilled the plaintext into an existing workspace file.
		assertNoNewArtifact(t, f.dir, before)
		assertNoPlaintextInWorkspace(t, f)
	})

	t.Run("empty plaintext write failure", func(t *testing.T) {
		f := newDeliveryFixture(t, []byte{})
		f.encrypt(t, "empty.age", f.plaintext)
		before := workspaceFiles(t, f.dir)

		output, err := f.runAge(t, "-d", "-i", f.keyPath, "-o", devFull, f.path("empty.age"))
		if err == nil {
			t.Fatal("decryption to /dev/full succeeded, want a write failure")
		}
		if !strings.Contains(string(output), "no space left on device") {
			t.Fatalf("stderr = %q, want ENOSPC write error", output)
		}
		assertNoNewArtifact(t, f.dir, before)
	})
}

// TestStandardOutputKeepsStreamingSemantics pins the other half of the bargain:
// whole-file buffering must not be imposed on the streaming path. Decrypting to
// standard output still yields the exact full plaintext through the ordinary
// streaming reader, including a payload large enough to span many chunks.
func TestStandardOutputKeepsStreamingSemantics(t *testing.T) {
	f := newDeliveryFixture(t, nil)
	f.encrypt(t, "input.age", f.plaintext)

	stdout, stderr, err := f.runAgeStdout(t, "-d", "-i", f.keyPath, f.path("input.age"))
	if err != nil {
		t.Fatalf("decrypt to stdout failed: %v\nstderr: %s", err, stderr)
	}
	if !bytes.Equal(stdout, f.plaintext) {
		t.Fatalf("stdout plaintext mismatch: got %d bytes, want %d", len(stdout), len(f.plaintext))
	}
	if len(stderr) != 0 {
		t.Fatalf("unexpected stderr: %q", stderr)
	}

	// The empty-plaintext streaming case must produce zero bytes on stdout.
	empty := newDeliveryFixture(t, []byte{})
	empty.encrypt(t, "empty.age", empty.plaintext)
	stdout, stderr, err = empty.runAgeStdout(t, "-d", "-i", empty.keyPath, empty.path("empty.age"))
	if err != nil {
		t.Fatalf("decrypt empty to stdout failed: %v\nstderr: %s", err, stderr)
	}
	if len(stdout) != 0 {
		t.Fatalf("empty plaintext produced %d stdout bytes, want 0", len(stdout))
	}
	if len(stderr) != 0 {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
}

// workspaceFiles returns the names of regular files currently in dir, as a set.
func workspaceFiles(t *testing.T, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read workspace: %v", err)
	}
	files := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.Type().IsRegular() {
			files[e.Name()] = true
		}
	}
	return files
}

// assertNoNewArtifact fails if the workspace gained a regular file that was not
// present in the before snapshot.
func assertNoNewArtifact(t *testing.T, dir string, before map[string]bool) {
	t.Helper()
	for name := range workspaceFiles(t, dir) {
		if !before[name] {
			t.Fatalf("unexpected output artifact %q left in workspace", name)
		}
	}
}

// assertNoPlaintextInWorkspace fails if any regular file in the workspace
// contains the sensitive (non-empty) plaintext. The encrypted input and key file
// do not contain it in recoverable form.
func assertNoPlaintextInWorkspace(t *testing.T, f *deliveryFixture) {
	t.Helper()
	if len(f.plaintext) == 0 {
		return // an empty plaintext can't be detected as a meaningful substring
	}
	for name := range workspaceFiles(t, f.dir) {
		data, err := os.ReadFile(filepath.Join(f.dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if bytes.Contains(data, f.plaintext) {
			t.Fatalf("sensitive plaintext found in workspace file %q (%d bytes)", name, len(data))
		}
	}
}

func truncateForLog(b []byte) string {
	const max = 64
	if len(b) <= max {
		return string(b)
	}
	return string(b[:max]) + "..."
}
