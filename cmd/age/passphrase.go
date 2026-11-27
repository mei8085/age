// Copyright 2026 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
)

// passphraseFileSizeLimit bounds how much of a passphrase file is read. A
// passphrase is short, so anything larger is refused rather than silently
// truncated, since a truncated read would apply a different passphrase than
// the one stored in the file.
const passphraseFileSizeLimit = 1 << 20 // 1 MiB

// passphraseFileFlag implements flag.Value for -P/--passphrase-file. It
// records whether the flag was set at all, so that an empty PATH is not
// confused with the flag being absent, and so that a passphrase file source
// can be selected even where an empty value is meaningful.
//
// The flag may be repeated only to the extent that it must be specified at
// most once: a single passphrase applies to the whole invocation.
type passphraseFileFlag struct {
	set   bool
	value string
}

func (f *passphraseFileFlag) String() string { return f.value }

func (f *passphraseFileFlag) Set(value string) error {
	if f.set {
		return errors.New("can only be specified once")
	}
	f.set = true
	f.value = value
	return nil
}

// passphraseSource, when passphraseFromFile is set, is the passphrase read
// from the file selected with -P/--passphrase-file. It replaces every
// passphrase prompt in this invocation, so that passphrase encryption and
// passphrase decryption can both run non-interactively.
//
// It is set exactly once, before any output is produced, so that an invalid or
// incomplete passphrase file fails before a consumable encrypted result is
// generated.
var (
	passphraseSource   string
	passphraseFromFile bool
)

// requestedPassphrase returns the passphrase selected with
// -P/--passphrase-file, if any, so that callers can skip the interactive
// prompt.
func requestedPassphrase() (string, bool) {
	return passphraseSource, passphraseFromFile
}

// readPassphraseFile reads a passphrase from the file at name.
//
// The whole contents are treated as a single passphrase: unlike recipients and
// identities files, the content is not parsed line by line. The optional
// trailing line terminator is an artifact of storing the passphrase in a text
// file and is not part of the passphrase itself, while any other whitespace
// (including trailing spaces and tabs, and embedded line breaks) is significant
// and preserved exactly.
//
// If name is "-", the passphrase is read from standard input, which is then
// marked as in use so that it can't also be used for the input or for a
// recipients or identities file.
//
// The passphrase is never included in the returned error, since errors are
// printed to the terminal.
func readPassphraseFile(name string) (string, error) {
	var f io.Reader
	if name == "-" {
		if stdinInUse {
			return "", fmt.Errorf("standard input is used for multiple purposes")
		}
		stdinInUse = true
		f = os.Stdin
	} else {
		file, err := os.Open(name)
		if err != nil {
			return "", fmt.Errorf("failed to open passphrase file %q: %v", name, err)
		}
		defer file.Close()
		f = file
	}

	b, err := io.ReadAll(io.LimitReader(f, passphraseFileSizeLimit+1))
	if err != nil {
		return "", fmt.Errorf("failed to read passphrase file %q: %v", name, err)
	}
	if len(b) > passphraseFileSizeLimit {
		return "", fmt.Errorf("passphrase file %q is too long", name)
	}
	pass, err := parsePassphrase(b)
	if err != nil {
		return "", fmt.Errorf("passphrase file %q: %v", name, err)
	}
	return pass, nil
}

// parsePassphrase turns the contents of a passphrase file into the passphrase.
//
// A single trailing line terminator is removed because it is how a text file
// ends its line, not part of the passphrase. No other byte is removed or
// normalized: whitespace inside the passphrase, including trailing spaces and
// tabs before the line terminator and embedded line breaks, is significant and
// preserved exactly.
func parsePassphrase(b []byte) (string, error) {
	switch {
	case bytes.HasSuffix(b, []byte("\r\n")):
		b = b[:len(b)-2]
	case bytes.HasSuffix(b, []byte("\n")):
		b = b[:len(b)-1]
	}

	if len(b) == 0 {
		// An empty passphrase is never valid, and is exactly what an empty or
		// truncated passphrase file would supply. Reject it here, before any
		// output is produced.
		return "", fmt.Errorf("passphrase is empty")
	}
	return string(b), nil
}
