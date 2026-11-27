// Copyright 2026 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package age_test

import (
	"bytes"
	"io"
	"slices"
	"testing"
	"testing/iotest"

	"filippo.io/age"
	"filippo.io/age/internal/format"
)

// TestDecryptIndependentOfReadFragmenting checks that the boundary between the
// authenticated header and the ciphertext payload is located correctly no
// matter how the underlying reader fragments its bytes. Every variant must
// decrypt to the identical plaintext.
func TestDecryptIndependentOfReadFragmenting(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	plaintext := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog\n"), 256)

	encrypted := &bytes.Buffer{}
	w, err := age.Encrypt(encrypted, identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data := encrypted.Bytes()

	readers := map[string]func() io.Reader{
		"plain":    func() io.Reader { return bytes.NewReader(data) },
		"one-byte": func() io.Reader { return iotest.OneByteReader(bytes.NewReader(data)) },
		"half":     func() io.Reader { return iotest.HalfReader(bytes.NewReader(data)) },
	}

	var want []byte
	for name, newReader := range readers {
		t.Run(name, func(t *testing.T) {
			r, err := age.Decrypt(newReader(), identity)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatalf("reading plaintext failed: %v", err)
			}
			if want == nil {
				want = got
			} else if !bytes.Equal(got, want) {
				t.Fatalf("plaintext differs under %s fragmentation", name)
			}
		})
	}
	if !bytes.Equal(want, plaintext) {
		t.Fatal("decrypted plaintext does not match the original")
	}
}

// TestDecryptIndependentOfRecipientOrdering checks that the same set of
// recipient stanzas in any order yields the same plaintext for every holder.
// Ordering is part of the authenticated header, so moving stanzas without
// re-wrapping must invalidate the MAC rather than silently decrypt.
func TestDecryptIndependentOfRecipientOrdering(t *testing.T) {
	identities := make([]age.Identity, 4)
	recipients := make([]age.Recipient, 4)
	for i := range identities {
		id, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		identities[i] = id
		recipients[i] = id.Recipient()
	}
	plaintext := []byte("order does not matter")

	encrypt := func(recs []age.Recipient) []byte {
		buf := &bytes.Buffer{}
		w, err := age.Encrypt(buf, recs...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(plaintext); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	forward := encrypt(recipients)
	reversedRecipients := slices.Clone(recipients)
	slices.Reverse(reversedRecipients)
	reversed := encrypt(reversedRecipients)

	// Each identity decrypts both orderings to the same plaintext.
	for i, id := range identities {
		for name, file := range map[string][]byte{"forward": forward, "reversed": reversed} {
			r, err := age.Decrypt(bytes.NewReader(file), id)
			if err != nil {
				t.Fatalf("identity %d failed on %s file: %v", i, name, err)
			}
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Fatalf("identity %d got different plaintext on %s file", i, name)
			}
		}
	}

	// Physically reordering the stanzas of an existing file changes the
	// authenticated bytes, so the original MAC must stop verifying.
	hdr, payload, err := format.Parse(bytes.NewReader(forward))
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(hdr.Recipients)
	tampered := &bytes.Buffer{}
	if err := hdr.Marshal(tampered); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(payload)
	if err != nil {
		t.Fatal(err)
	}
	tampered.Write(rest)
	for _, id := range identities {
		if _, err := age.Decrypt(bytes.NewReader(tampered.Bytes()), id); err == nil {
			t.Fatal("reordered header with a stale MAC was accepted")
		}
	}
}

// TestUnknownExtensionStanzaIsAuthenticated checks that a stanza type unknown
// to the built-in identities is carried through parsing and remains inside the
// authenticated header: it survives a parse/marshal round-trip, and mutating
// any authenticated stanza invalidates the header MAC.
func TestUnknownExtensionStanzaIsAuthenticated(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("extensions are authenticated")

	encrypted := &bytes.Buffer{}
	w, err := age.Encrypt(encrypted, identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// An unknown extension stanza round-trips through parse/marshal without
	// being dropped, keeping it part of the authenticated header.
	hdr, _, err := format.Parse(bytes.NewReader(encrypted.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	extension := &format.Stanza{Type: "unknown-extension", Body: []byte("opaque")}
	hdr.Recipients = append(hdr.Recipients, extension)
	rb := &bytes.Buffer{}
	if err := hdr.Marshal(rb); err != nil {
		t.Fatalf("header with unknown extension failed to marshal: %v", err)
	}
	reParsed, _, err := format.Parse(bytes.NewReader(rb.Bytes()))
	if err != nil {
		t.Fatalf("header with unknown extension failed to parse: %v", err)
	}
	if !slices.ContainsFunc(reParsed.Recipients, func(s *format.Stanza) bool {
		return s.Type == "unknown-extension" && bytes.Equal(s.Body, extension.Body)
	}) {
		t.Fatal("unknown extension stanza did not survive a parse/marshal round-trip")
	}

	// Mutating an authenticated stanza body of a valid file must invalidate
	// the header MAC and be rejected.
	tampered := bytes.Clone(encrypted.Bytes())
	marker := []byte("-> X25519 ")
	idx := bytes.Index(tampered, marker)
	if idx < 0 {
		t.Fatal("X25519 stanza marker not found")
	}
	lineEnd := bytes.IndexByte(tampered[idx:], '\n')
	if lineEnd < 0 {
		t.Fatal("stanza opening line not terminated")
	}
	bodyStart := idx + lineEnd + 1
	tampered[bodyStart] ^= 0xFF
	if _, err := age.Decrypt(bytes.NewReader(tampered), identity); err == nil {
		t.Fatal("tampering with an authenticated stanza body was accepted")
	}

	// The untouched original still decrypts correctly.
	r, err := age.Decrypt(bytes.NewReader(encrypted.Bytes()), identity)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("valid file no longer decrypts after the tamper test")
	}
}
