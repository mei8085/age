// Copyright 2026 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePassphrase(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr string
	}{
		{name: "plain", in: "correct horse", want: "correct horse"},
		{name: "no terminator", in: "secret", want: "secret"},
		{name: "LF terminator removed", in: "secret\n", want: "secret"},
		{name: "CRLF terminator removed", in: "secret\r\n", want: "secret"},
		{name: "trailing space is significant", in: "secret \n", want: "secret "},
		{name: "trailing tab is significant", in: "secret\t\n", want: "secret\t"},
		{name: "leading space is significant", in: " secret\n", want: " secret"},
		{name: "inner space is significant", in: "two  spaces\n", want: "two  spaces"},
		{name: "embedded newline is part of passphrase", in: "line1\nline2\n", want: "line1\nline2"},
		{name: "only one trailing terminator removed", in: "secret\n\n", want: "secret\n"},
		{name: "lone CR is not a terminator", in: "secret\r", want: "secret\r"},
		{name: "empty", in: "", wantErr: "passphrase is empty"},
		{name: "only LF", in: "\n", wantErr: "passphrase is empty"},
		{name: "only CRLF", in: "\r\n", wantErr: "passphrase is empty"},
		{name: "only spaces are a valid passphrase", in: " \n", want: " "},
		{name: "arbitrary bytes are preserved", in: "\xff\x00\xfe\n", want: "\xff\x00\xfe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parsePassphrase([]byte(tt.in))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parsePassphrase(%q) error = %v, want %q", tt.in, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parsePassphrase(%q) unexpected error: %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("parsePassphrase(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestReadPassphraseFileErrorsDoNotLeakPassphrase(t *testing.T) {
	dir := t.TempDir()
	// A file that is too long to be a passphrase must be rejected without
	// echoing any of its contents.
	name := filepath.Join(dir, "long.txt")
	if err := os.WriteFile(name, []byte(strings.Repeat("super-secret-", passphraseFileSizeLimit)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := readPassphraseFile(name)
	if err == nil {
		t.Fatal("expected an error for an over-long passphrase file")
	}
	if strings.Contains(err.Error(), "super-secret") {
		t.Errorf("error leaks passphrase contents: %v", err)
	}
}

func TestReadPassphraseFileMissing(t *testing.T) {
	_, err := readPassphraseFile(filepath.Join(t.TempDir(), "nope.txt"))
	if err == nil {
		t.Fatal("expected an error for a missing passphrase file")
	}
}

// TestPassphraseFileFlagOnce checks that -P/--passphrase-file can only be
// specified once: a single passphrase applies to the whole invocation.
func TestPassphraseFileFlagOnce(t *testing.T) {
	var f passphraseFileFlag
	if err := f.Set("a.txt"); err != nil {
		t.Fatalf("first Set: %v", err)
	}
	if !f.set || f.value != "a.txt" {
		t.Errorf("flag = %+v, want set with value a.txt", f)
	}
	if err := f.Set("b.txt"); err == nil {
		t.Error("second Set succeeded, want error")
	}
	if f.value != "a.txt" {
		t.Errorf("value changed to %q after rejected second Set", f.value)
	}
}
