// Copyright 2026 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.18

// These are end-to-end integration tests for the ASCII armor text envelope.
//
// They cover the whole path from reading armored text (armor.NewReader) to
// decrypting the enclosed age file (age.Decrypt), protecting the two distinct
// integrity boundaries involved:
//
//   - the armor closing marker bounds the text envelope: a missing or truncated
//     END marker must surface as an error rather than a complete-looking read;
//   - the STREAM authenticated last chunk bounds the inner encrypted file: an
//     incomplete payload must fail the final read instead of being reported as
//     a whole file.
//
// They also pin the public reading contract: the line terminators and leading
// and trailing whitespace that the armor format explicitly tolerates keep
// working, while trailing text or a second armored envelope are rejected
// instead of being silently merged into the first exhibit.
package armor_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
	"filippo.io/age/internal/format"
	"filippo.io/age/internal/stream"
)

// makeArmoredFile encrypts plaintext to a freshly generated X25519 identity and
// returns the armored text together with the identity that can decrypt it.
func makeArmoredFile(t *testing.T, plaintext []byte) (armored []byte, identity *age.X25519Identity) {
	t.Helper()

	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("GenerateX25519Identity: %v", err)
	}

	armoredBuf := &bytes.Buffer{}
	armorWriter := armor.NewWriter(armoredBuf)
	enc, err := age.Encrypt(armorWriter, identity.Recipient())
	if err != nil {
		t.Fatalf("age.Encrypt: %v", err)
	}
	if _, err := enc.Write(plaintext); err != nil {
		t.Fatalf("writing plaintext: %v", err)
	}
	if err := enc.Close(); err != nil {
		t.Fatalf("closing encrypted file: %v", err)
	}
	if err := armorWriter.Close(); err != nil {
		t.Fatalf("closing armor: %v", err)
	}
	return armoredBuf.Bytes(), identity
}

// readArmor exercises the armor reading contract on its own: it returns the
// decoded envelope bytes (the inner, still-encrypted age file) and whatever
// error the stream produced on the final read.
func readArmor(t *testing.T, r io.Reader) ([]byte, error) {
	t.Helper()
	out, err := io.ReadAll(armor.NewReader(r))
	return out, err
}

// decryptArmored drives the full public path: armored text -> armor.NewReader
// -> age.Decrypt -> plaintext, returning the plaintext and the final read
// error. A non-nil error here means the exhibit must not be treated as a
// complete, authenticated file.
func decryptArmored(t *testing.T, armored []byte, identity age.Identity) ([]byte, error) {
	t.Helper()

	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(armored)), identity)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestArmoredRoundTrip(t *testing.T) {
	// Include an empty file, a small one, one aligned to an armor line, and a
	// multi-chunk plaintext so the STREAM last-chunk boundary is exercised both
	// inside a single chunk and across chunks.
	sizes := []int{0, 1, 611, format.BytesPerLine * 10, stream.ChunkSize + 123}
	plaintexts := make([][]byte, len(sizes))
	for i, size := range sizes {
		plaintexts[i] = make([]byte, size)
		if _, err := rand.Read(plaintexts[i]); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
	}

	// The text transformations the armor format promises to accept. Every one
	// of them must keep both the decoded ciphertext and the decrypted
	// plaintext byte-for-byte accurate.
	variants := []struct {
		name  string
		apply func([]byte) []byte
	}{
		{
			name:  "canonical",
			apply: func(b []byte) []byte { return b },
		},
		{
			name:  "CRLF",
			apply: func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")) },
		},
		{
			name:  "no trailing newline after footer",
			apply: func(b []byte) []byte { return bytes.TrimSuffix(b, []byte("\n")) },
		},
		{
			name: "CRLF with no newline after the final footer",
			apply: func(b []byte) []byte {
				crlf := bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
				return bytes.TrimSuffix(crlf, []byte("\r\n"))
			},
		},
		{
			name:  "leading blank lines",
			apply: func(b []byte) []byte { return append(append([]byte(nil), []byte("\n  \n\t\n")...), b...) },
		},
		{
			name:  "trailing whitespace",
			apply: func(b []byte) []byte { return append(append([]byte(nil), b...), []byte("\n \t \n")...) },
		},
		{
			name: "leading and trailing whitespace",
			apply: func(b []byte) []byte {
				return append(append([]byte("\n\n"), b...), []byte("\n\n")...)
			},
		},
	}

	for i, size := range sizes {
		t.Run(sizeName(size), func(t *testing.T) {
			wantPlain := plaintexts[i]
			armoredData, identity := makeArmoredFile(t, wantPlain)

			// The bytes produced by the armor writer are the reference inner
			// encrypted file that every accepted text variant must reproduce.
			wantCipher, err := readArmor(t, bytes.NewReader(armoredData))
			if err != nil {
				t.Fatalf("reading canonical armor: %v", err)
			}

			for _, v := range variants {
				t.Run(v.name, func(t *testing.T) {
					input := v.apply(armoredData)

					gotCipher, err := readArmor(t, bytes.NewReader(input))
					if err != nil {
						t.Fatalf("armor read failed for accepted variant %q: %v", v.name, err)
					}
					if !bytes.Equal(gotCipher, wantCipher) {
						t.Errorf("decoded ciphertext mismatch for %q: got %d bytes, want %d",
							v.name, len(gotCipher), len(wantCipher))
					}

					gotPlain, err := decryptArmored(t, input, identity)
					if err != nil {
						t.Fatalf("decrypt failed for accepted variant %q: %v", v.name, err)
					}
					if !bytes.Equal(gotPlain, wantPlain) {
						t.Errorf("decrypted plaintext mismatch for %q: got %d bytes, want %d",
							v.name, len(gotPlain), len(wantPlain))
					}
				})
			}
		})
	}
}

func TestArmoredTruncation(t *testing.T) {
	plaintext := bytes.Repeat([]byte("armor-boundary-"), 200)
	armoredData, identity := makeArmoredFile(t, plaintext)

	footerIndex := bytes.Index(armoredData, []byte(armor.Footer))
	if footerIndex < 0 {
		t.Fatal("armored output does not contain the END marker")
	}

	cuts := []struct {
		name string
		data []byte
	}{
		{
			name: "everything through the start of the END marker removed",
			data: armoredData[:footerIndex],
		},
		{
			name: "END marker truncated before its closing dashes",
			// A complete footer line is required; a partial marker is not a
			// valid closing line.
			data: armoredData[:footerIndex+len(armor.Footer)-4],
		},
		{
			name: "cut in the middle of the last base64 line",
			data: armoredData[:footerIndex-2],
		},
		{
			name: "cut in the middle of an earlier base64 line",
			data: armoredData[:len(armoredData)/2],
		},
		{
			name: "header only",
			data: armoredData[:len(armor.Header)+1],
		},
	}

	for _, cut := range cuts {
		t.Run(cut.name, func(t *testing.T) {
			// The armor envelope itself must not be reported as fully read.
			cipher, armorErr := readArmor(t, bytes.NewReader(cut.data))
			if armorErr == nil {
				t.Fatalf("armor read of truncated envelope returned nil error and %d bytes", len(cipher))
			}

			// And the end-to-end decrypt path must reject it as well, so a
			// truncated text envelope can never masquerade as a complete age
			// file.
			out, decryptErr := decryptArmored(t, cut.data, identity)
			if decryptErr == nil {
				t.Fatalf("decrypt of truncated armor unexpectedly succeeded with %d bytes", len(out))
			}
			// Whatever partial plaintext may have been produced must not be
			// mistaken for the full, authenticated plaintext.
			if bytes.Equal(out, plaintext) && len(plaintext) > 0 {
				t.Fatal("truncated armor yielded the complete plaintext without an error")
			}
		})
	}
}

func TestInnerFileTruncation(t *testing.T) {
	// A plaintext larger than one STREAM chunk guarantees the truncation lands
	// on an authenticated chunk boundary rather than merely changing the header.
	plaintext := make([]byte, stream.ChunkSize+4096)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	armoredData, identity := makeArmoredFile(t, plaintext)

	intactCipher, err := readArmor(t, bytes.NewReader(armoredData))
	if err != nil {
		t.Fatalf("reading intact armor: %v", err)
	}

	// Truncate the decoded inner encrypted file at several points, then re-armor
	// it so the text envelope stays well-formed: the failure must now come from
	// the inner STREAM authentication, not from the armor layer.
	truncations := []struct {
		name   string
		length int
	}{
		{"drop the final authenticated chunk entirely", len(intactCipher) - 1},
		{"cut well inside the payload", len(intactCipher) - 100},
		{"cut across the first chunk", 64},
		{"keep only the header and nonce region", 32},
	}

	for _, trunc := range truncations {
		t.Run(trunc.name, func(t *testing.T) {
			if trunc.length >= len(intactCipher) {
				t.Fatalf("truncation length %d is not shorter than %d",
					trunc.length, len(intactCipher))
			}
			inner := intactCipher[:trunc.length]

			rearmored := &bytes.Buffer{}
			w := armor.NewWriter(rearmored)
			if _, err := w.Write(inner); err != nil {
				t.Fatalf("re-armoring truncated inner file: %v", err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("closing armor: %v", err)
			}

			// The armor layer is valid by construction and must hand back exactly
			// the truncated inner bytes...
			gotCipher, armorErr := readArmor(t, bytes.NewReader(rearmored.Bytes()))
			if armorErr != nil {
				t.Fatalf("valid armor around truncated inner file should decode, got: %v", armorErr)
			}
			if !bytes.Equal(gotCipher, inner) {
				t.Fatalf("armor delivered %d bytes, want the %d truncated bytes",
					len(gotCipher), len(inner))
			}

			// ...but the final decrypt read must fail authentication instead of
			// presenting the truncated data as a complete plaintext.
			out, decryptErr := decryptArmored(t, rearmored.Bytes(), identity)
			if decryptErr == nil {
				t.Fatalf("decrypt of truncated inner file unexpectedly succeeded with %d bytes", len(out))
			}
			if bytes.Equal(out, plaintext) {
				t.Fatal("truncated inner file produced the full plaintext without an error")
			}
		})
	}

	// A single-byte flip inside an otherwise complete, valid envelope must
	// likewise be caught by STREAM authentication, proving the integrity check
	// is not limited to length truncation.
	t.Run("tampered ciphertext byte", func(t *testing.T) {
		tampered := bytes.Clone(intactCipher)
		tampered[len(tampered)/2] ^= 0x80

		rearmored := &bytes.Buffer{}
		w := armor.NewWriter(rearmored)
		if _, err := w.Write(tampered); err != nil {
			t.Fatalf("re-armoring tampered inner file: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("closing armor: %v", err)
		}

		out, decryptErr := decryptArmored(t, rearmored.Bytes(), identity)
		if decryptErr == nil {
			t.Fatalf("decrypt of tampered inner file unexpectedly succeeded with %d bytes", len(out))
		}
		if bytes.Equal(out, plaintext) {
			t.Fatal("tampered inner file produced the full plaintext without an error")
		}
	})
}

func TestTrailingData(t *testing.T) {
	plaintext := []byte("nothing after the footer may be absorbed")
	armoredData, identity := makeArmoredFile(t, plaintext)

	t.Run("non-whitespace text after footer", func(t *testing.T) {
		withTrailer := bytes.Join([][]byte{
			armoredData,
			[]byte("this is not part of the exhibit\n"),
		}, nil)

		out, err := decryptArmored(t, withTrailer, identity)
		if err == nil {
			t.Fatalf("decrypt accepted trailing text, returned %d bytes", len(out))
		}
		var armorErr *armor.Error
		if !errors.As(err, &armorErr) {
			t.Errorf("expected an *armor.Error for trailing text, got %T: %v", err, err)
		}
		if !strings.Contains(err.Error(), "trailing") {
			t.Errorf("error does not mention the trailing data: %v", err)
		}
	})

	t.Run("second armor envelope after footer", func(t *testing.T) {
		otherPlaintext := []byte("a second, unrelated exhibit")
		otherArmored, _ := makeArmoredFile(t, otherPlaintext)

		combined := bytes.Join([][]byte{armoredData, otherArmored}, []byte("\n"))

		// At the armor contract level, the second envelope must not be appended
		// to the first one's decoded bytes.
		cipher, err := readArmor(t, bytes.NewReader(combined))
		if err == nil {
			t.Fatalf("armor read silently accepted a second envelope, %d bytes", len(cipher))
		}
		var armorErr *armor.Error
		if !errors.As(err, &armorErr) {
			t.Errorf("expected an *armor.Error for the second envelope, got %T: %v", err, err)
		}

		// End to end, decryption must fail rather than merge two exhibits.
		out, err := decryptArmored(t, combined, identity)
		if err == nil {
			t.Fatalf("decrypt silently merged two armored envelopes, %d bytes", len(out))
		}
		if bytes.Equal(out, plaintext) {
			t.Fatal("second envelope was silently merged into the first exhibit")
		}
	})

	t.Run("whitespace-only trailer stays accepted", func(t *testing.T) {
		// Compatibility anchor: whitespace alone after the footer is explicitly
		// tolerated by the armor format and must keep decrypting correctly.
		withWhitespace := append(bytes.Clone(armoredData), []byte(" \t\n  \n")...)
		out, err := decryptArmored(t, withWhitespace, identity)
		if err != nil {
			t.Fatalf("whitespace-only trailer rejected: %v", err)
		}
		if !bytes.Equal(out, plaintext) {
			t.Fatalf("plaintext mismatch with whitespace trailer: got %q, want %q", out, plaintext)
		}
	})
}

func sizeName(size int) string {
	switch size {
	case 0:
		return "empty"
	case stream.ChunkSize + 123:
		return "multi-chunk"
	default:
		return "size-" + strconv.Itoa(size)
	}
}
