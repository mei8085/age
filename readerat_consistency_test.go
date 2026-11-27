// Copyright 2026 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package age_test

// These integration tests check that the streaming read contract (age.Decrypt)
// and the random-access read contract (age.DecryptReaderAt) are two views of
// the same authenticated STREAM payload: a given plaintext position is bound
// to the same authenticated chunk regardless of how it is reached, and both
// paths derive the same end-of-file information.
//
// The correctness oracle is always the original plaintext plus expectations
// derived independently from the age-encryption.org/v1 STREAM wire format,
// never the output of one read path used to certify the other. Ranges that
// cannot be authenticated, or that are not backed by a complete valid
// structure, must never be delivered as valid plaintext.

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"testing"
	"testing/iotest"

	"filippo.io/age"
)

// STREAM wire-format constants, per age-encryption.org/v1. The payload is
// split into fixed 64 KiB plaintext chunks, each sealed independently with
// ChaCha20-Poly1305 (16 bytes of authentication tag), and the final chunk is
// sealed with the last-chunk flag set in its STREAM nonce. The empty
// plaintext is the only case that produces an empty final chunk.
const (
	specChunkSize    = 64 * 1024
	specTagSize      = 16
	specEncChunkSize = specChunkSize + specTagSize
	specNonceSize    = 16 // payload key/nonce following the age header
)

// specChunkCount returns the number of STREAM chunks assigned to a plaintext
// of plaintextSize bytes, computed from the wire format rather than from
// either decryption implementation.
func specChunkCount(plaintextSize int64) int64 {
	if plaintextSize == 0 {
		return 1
	}
	return (plaintextSize + specChunkSize - 1) / specChunkSize
}

// encryptFile generates a random identity and returns an encrypted file
// together with the exact plaintext and identity used to produce it. The
// plaintext is the independent oracle shared by every read path.
func encryptFile(t *testing.T, plaintext []byte) (file []byte, identity *age.X25519Identity) {
	t.Helper()
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	buf := &bytes.Buffer{}
	w, err := age.Encrypt(buf, identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), identity
}

// payloadOffset returns the offset at which the STREAM payload (nonce followed
// by sealed chunks) begins, located through the public header parsing API
// instead of hard-coded header lengths.
func payloadOffset(t *testing.T, file []byte) int64 {
	t.Helper()
	header, err := age.ExtractHeader(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	return int64(len(header)) + specNonceSize
}

func uniqueInt64(values ...int64) []int64 {
	seen := make(map[int64]struct{}, len(values))
	var out []int64
	for _, v := range values {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// TestDecryptPathsAgreeOnChunkBoundaries verifies that plaintext positions on
// either side of every STREAM chunk boundary resolve to the same authenticated
// bytes through both reading modes, whose on-wire chunk layout is checked
// against the STREAM format independently of the decryption code.
func TestDecryptPathsAgreeOnChunkBoundaries(t *testing.T) {
	// Sizes chosen around every interesting boundary condition: empty,
	// partial, exactly-full, and multi-chunk plaintexts, including plaintexts
	// with a full-length final chunk (no short final chunk to signal the end).
	plaintextSizes := []int64{
		0, 1, 7, specChunkSize - 1, specChunkSize, specChunkSize + 1,
		2*specChunkSize - 1, 2 * specChunkSize, 2*specChunkSize + 1,
		3*specChunkSize + 123,
	}

	for _, plaintextSize := range plaintextSizes {
		t.Run(fmt.Sprintf("size=%d", plaintextSize), func(t *testing.T) {
			plaintext := make([]byte, plaintextSize)
			if _, err := rand.Read(plaintext); err != nil {
				t.Fatal(err)
			}
			file, identity := encryptFile(t, plaintext)
			encSize := int64(len(file))
			payloadOff := payloadOffset(t, file)

			// Format-derived layout expectations, independent of both readers.
			wantChunks := specChunkCount(plaintextSize)
			wantEncPayload := plaintextSize + wantChunks*specTagSize
			if got := encSize - payloadOff; got != wantEncPayload {
				t.Fatalf("encrypted payload size = %d, want %d per STREAM format", got, wantEncPayload)
			}
			finalPlainLen := plaintextSize - (wantChunks-1)*specChunkSize
			wantFinalEnc := finalPlainLen + specTagSize
			gotFinalEnc := encSize - (payloadOff + (wantChunks-1)*specEncChunkSize)
			if gotFinalEnc != wantFinalEnc {
				t.Errorf("final sealed chunk size = %d, want %d", gotFinalEnc, wantFinalEnc)
			}

			streamReader, err := age.Decrypt(bytes.NewReader(file), identity)
			if err != nil {
				t.Fatalf("age.Decrypt: %v", err)
			}
			rAt, gotSize, err := age.DecryptReaderAt(bytes.NewReader(file), encSize, identity)
			if err != nil {
				t.Fatalf("age.DecryptReaderAt: %v", err)
			}
			if gotSize != plaintextSize {
				t.Errorf("reported plaintext size = %d, want %d", gotSize, plaintextSize)
			}

			// iotest.TestReader exercises the full io.Reader contract, including
			// varying buffer sizes (down to one byte), empty reads, and sticky
			// EOF, against the original plaintext as the oracle.
			if plaintextSize > 1000 && testing.Short() {
				t.Skip("skipping exhaustive iotest.TestReader on large input in short mode")
			}
			if err := iotest.TestReader(streamReader, plaintext); err != nil {
				t.Errorf("streaming reader contract: %v", err)
			}
			if err := iotest.TestReader(io.NewSectionReader(rAt, 0, gotSize), plaintext); err != nil {
				t.Errorf("random-access reader contract: %v", err)
			}

			// Random-access matrix: every offset around every chunk boundary
			// crossed by reads of many lengths, including zero-length reads
			// and reads that run past the authenticated end.
			offsets := []int64{0, plaintextSize}
			for c := int64(1); c < wantChunks; c++ {
				boundary := c * specChunkSize
				offsets = append(offsets, boundary-1, boundary, boundary+1)
			}
			lengths := uniqueInt64(
				0, 1, 2, 7, 63, 64, 4096,
				specChunkSize-1, specChunkSize, specChunkSize+1,
				plaintextSize+64,
			)
			for _, off := range uniqueInt64(offsets...) {
				if off > plaintextSize {
					continue
				}
				for _, length := range lengths {
					p := make([]byte, length)
					n, err := rAt.ReadAt(p, off)
					wantN := min(length, plaintextSize-off)
					if int64(n) != wantN {
						t.Errorf("ReadAt(off=%d,len=%d): n=%d, want %d", off, length, n, wantN)
					}
					// Every delivered byte must be a byte of the original file.
					if n > 0 && !bytes.Equal(p[:n], plaintext[off:off+int64(n)]) {
						t.Errorf("ReadAt(off=%d,len=%d): delivered data outside the original plaintext", off, length)
					}
					wantErr := io.EOF
					if length == 0 || off+wantN < plaintextSize {
						wantErr = nil
					}
					if err != wantErr {
						t.Errorf("ReadAt(off=%d,len=%d): err=%v, want %v", off, length, err, wantErr)
					}
				}
			}

			// An out-of-range offset cannot return any plaintext.
			p := make([]byte, 16)
			if n, err := rAt.ReadAt(p, plaintextSize+1); err == nil || n != 0 {
				t.Errorf("ReadAt beyond end: n=%d, err=%v, want 0 and an error", n, err)
			}

			// ReadAt is documented as safe for concurrent use: every goroutine
			// must independently resolve its range to the bytes of the original
			// plaintext, with the same position-to-chunk binding.
			if plaintextSize > 0 {
				t.Run("concurrent", func(t *testing.T) {
					t.Parallel()
					const goroutines = 8
					const iterations = 50
					errc := make(chan error, goroutines)
					for g := range goroutines {
						go func(id int) {
							for i := range iterations {
								off := int64((id*iterations + i) * 37 % int(plaintextSize))
								length := min(int64(256), plaintextSize-off)
								buf := make([]byte, length)
								n, err := rAt.ReadAt(buf, off)
								if int64(n) != length {
									errc <- fmt.Errorf("n=%d, want %d at off=%d", n, length, off)
									return
								}
								if off+length == plaintextSize && err != io.EOF {
									errc <- fmt.Errorf("err=%v at end, want io.EOF", err)
									return
								}
								if off+length < plaintextSize && err != nil {
									errc <- fmt.Errorf("unexpected err=%v at off=%d", err, off)
									return
								}
								if !bytes.Equal(buf, plaintext[off:off+length]) {
									errc <- fmt.Errorf("data mismatch at off=%d", off)
									return
								}
							}
							errc <- nil
						}(g)
					}
					for range goroutines {
						if err := <-errc; err != nil {
							t.Error(err)
						}
					}
				})
			}

			// Streaming pass targeted at the bytes immediately on either side
			// of each chunk boundary: the sequential path authenticates chunk
			// by chunk, yet the positions must land on the same bytes as the
			// random-access path (both checked against the original plaintext).
			sr, err := age.Decrypt(bytes.NewReader(file), identity)
			if err != nil {
				t.Fatal(err)
			}
			var cursor int64
			for c := int64(1); c < wantChunks; c++ {
				boundary := c * specChunkSize
				if _, err := io.CopyN(io.Discard, sr, boundary-1-cursor); err != nil {
					t.Fatal(err)
				}
				windowLen := min(int64(3), plaintextSize-(boundary-1))
				window := make([]byte, windowLen)
				if _, err := io.ReadFull(sr, window); err != nil {
					t.Fatalf("streaming read at boundary %d: %v", boundary, err)
				}
				if !bytes.Equal(window, plaintext[boundary-1:boundary-1+windowLen]) {
					t.Errorf("streaming bytes at boundary %d do not match the original plaintext", boundary)
				}
				cursor = boundary - 1 + windowLen
			}
		})
	}
}

// TestDecryptPathsAgreeOnEOF verifies that both reading modes derive the same
// end-of-file information: the authenticated plaintext size, a sticky EOF for
// streaming reads, and io.EOF exactly at the reported size for random-access
// reads, with no bytes delivered past it.
func TestDecryptPathsAgreeOnEOF(t *testing.T) {
	for _, plaintextSize := range []int64{0, 100, specChunkSize, 2*specChunkSize + 500} {
		t.Run(fmt.Sprintf("size=%d", plaintextSize), func(t *testing.T) {
			plaintext := make([]byte, plaintextSize)
			if _, err := rand.Read(plaintext); err != nil {
				t.Fatal(err)
			}
			file, identity := encryptFile(t, plaintext)
			encSize := int64(len(file))

			// Streaming EOF contract.
			sr, err := age.Decrypt(bytes.NewReader(file), identity)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(sr)
			if err != nil {
				t.Fatalf("streaming read: %v", err)
			}
			if int64(len(got)) != plaintextSize {
				t.Fatalf("streaming length = %d, want %d", len(got), plaintextSize)
			}
			if !bytes.Equal(got, plaintext) {
				t.Error("streaming output does not match the original plaintext")
			}
			var one [1]byte
			if n, err := sr.Read(one[:]); n != 0 || err != io.EOF {
				t.Errorf("read after end: n=%d, err=%v, want 0 and io.EOF", n, err)
			}

			// Random-access EOF contract.
			rAt, size, err := age.DecryptReaderAt(bytes.NewReader(file), encSize, identity)
			if err != nil {
				t.Fatalf("DecryptReaderAt: %v", err)
			}
			if size != plaintextSize {
				t.Errorf("reported size = %d, want %d", size, plaintextSize)
			}
			p := make([]byte, 64)
			if n, err := rAt.ReadAt(p, size); err != io.EOF || n != 0 {
				t.Errorf("ReadAt at end: n=%d, err=%v, want 0 and io.EOF", n, err)
			}
			// Zero-length reads never report EOF, even at the end.
			if n, err := rAt.ReadAt(make([]byte, 0), size); err != nil || n != 0 {
				t.Errorf("zero-length ReadAt at end: n=%d, err=%v, want 0 and nil", n, err)
			}
			if plaintextSize > 0 {
				p = make([]byte, 32)
				n, err := rAt.ReadAt(p, size-1)
				if err != io.EOF || n != 1 {
					t.Errorf("ReadAt of last byte: n=%d, err=%v, want 1 and io.EOF", n, err)
				}
				if p[0] != plaintext[size-1] {
					t.Error("last delivered byte does not match the original plaintext")
				}
				// An oversized read stops exactly at the authenticated end.
				big := make([]byte, size+100)
				n, err = rAt.ReadAt(big, size-5)
				if err != io.EOF || n != 5 {
					t.Errorf("oversized ReadAt: n=%d, err=%v, want 5 and io.EOF", n, err)
				}
				if !bytes.Equal(big[:5], plaintext[size-5:]) {
					t.Error("oversized ReadAt delivered bytes outside the original plaintext")
				}
			}
		})
	}
}

// TestTamperedChunkIsNotDelivered flips a byte inside every sealed chunk in
// turn and checks that neither reading mode delivers the unauthenticated
// range as valid plaintext. Delivered prefixes, if any, must still match the
// original plaintext exactly.
func TestTamperedChunkIsNotDelivered(t *testing.T) {
	// Four chunks: three full chunks and a short final one.
	plaintextSize := int64(3*specChunkSize + 500)
	plaintext := make([]byte, plaintextSize)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}
	file, identity := encryptFile(t, plaintext)
	payloadOff := payloadOffset(t, file)
	encSize := int64(len(file))
	chunks := specChunkCount(plaintextSize)

	for chunk := int64(0); chunk < chunks; chunk++ {
		t.Run(fmt.Sprintf("chunk=%d", chunk), func(t *testing.T) {
			tampered := bytes.Clone(file)
			// Flip a byte well inside the sealed chunk's ciphertext.
			tampered[payloadOff+chunk*specEncChunkSize+7] ^= 0xFF
			chunkStart := chunk * specChunkSize

			// The final chunk is authenticated eagerly by the constructor,
			// because the plaintext size is derived from it.
			rAt, _, err := age.DecryptReaderAt(bytes.NewReader(tampered), encSize, identity)
			if chunk == chunks-1 {
				if err == nil {
					t.Fatal("tampered final chunk: expected constructor error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("DecryptReaderAt with intact final chunk: %v", err)
			}

			// A range wholly inside the tampered chunk fails with no bytes.
			p := make([]byte, 128)
			if n, err := rAt.ReadAt(p, chunkStart); err == nil || n != 0 {
				t.Errorf("read inside tampered chunk: n=%d, err=%v, want 0 and an error", n, err)
			}

			if chunk > 0 {
				// A read straddling the boundary into the tampered chunk may
				// hand back only the intact prefix, never a tampered byte.
				straddle := make([]byte, 256)
				n, err := rAt.ReadAt(straddle, chunkStart-64)
				if err == nil {
					t.Error("straddle read into tampered chunk: expected error, got nil")
				}
				if n != 64 {
					t.Errorf("straddle read delivered %d bytes, want exactly the 64 intact prefix bytes", n)
				}
				if n > 0 && !bytes.Equal(straddle[:n], plaintext[chunkStart-64:chunkStart-64+int64(n)]) {
					t.Error("straddle read delivered data not present in the original plaintext")
				}
				// A failed authentication must not poison other ranges.
				good := make([]byte, 64)
				if _, err := rAt.ReadAt(good, 0); err != nil {
					t.Errorf("intact first chunk unreadable after a failed read: %v", err)
				} else if !bytes.Equal(good, plaintext[:64]) {
					t.Error("intact range no longer matches the original plaintext")
				}
				prev := make([]byte, 32)
				prevOff := (chunk-1)*specChunkSize + 10
				if _, err := rAt.ReadAt(prev, prevOff); err != nil {
					t.Errorf("intact preceding chunk unreadable: %v", err)
				} else if !bytes.Equal(prev, plaintext[prevOff:prevOff+32]) {
					t.Error("preceding chunk no longer matches the original plaintext")
				}
			} else {
				// Nothing authenticated precedes the first chunk.
				if n, err := rAt.ReadAt(make([]byte, 16), 0); err == nil || n != 0 {
					t.Errorf("tampered first chunk: n=%d, err=%v, want 0 and an error", n, err)
				}
			}

			// Streaming mode must surface the authentication failure and may
			// only deliver the fully authenticated prefix before the chunk.
			sr, err := age.Decrypt(bytes.NewReader(tampered), identity)
			if err != nil {
				t.Fatalf("Decrypt constructor: %v", err)
			}
			out, err := io.ReadAll(sr)
			if err == nil {
				t.Error("streaming read of tampered file: expected error, got nil")
			}
			maxDelivered := chunk * specChunkSize
			if int64(len(out)) > maxDelivered {
				t.Errorf("streaming path delivered %d bytes, past the tampered chunk boundary at %d", len(out), maxDelivered)
			}
			if !bytes.Equal(out, plaintext[:len(out)]) {
				t.Error("streaming path delivered bytes not present in the original plaintext")
			}
		})
	}
}

// TestTruncatedAndAppendedFilesRejected checks that files whose complete
// structure cannot be established (truncation, trailing data, or a declared
// size inconsistent with the STREAM chunk layout) are refused by both reading
// modes instead of being delivered as valid plaintext.
func TestTruncatedAndAppendedFilesRejected(t *testing.T) {
	// A plaintext of exactly one full chunk: appending data is detectable only
	// by examining what follows the (full-length) final chunk.
	fullChunk := make([]byte, specChunkSize)
	if _, err := rand.Read(fullChunk); err != nil {
		t.Fatal(err)
	}
	singleFile, singleID := encryptFile(t, fullChunk)
	singleEncSize := int64(len(singleFile))

	expectStreamFailure := func(name string, data []byte, id age.Identity) {
		t.Helper()
		r, err := age.Decrypt(bytes.NewReader(data), id)
		if err != nil {
			t.Fatalf("%s: Decrypt constructor error: %v", name, err)
		}
		if out, err := io.ReadAll(r); err == nil {
			t.Errorf("%s: streaming path accepted invalid structure, delivered %d bytes", name, len(out))
		}
	}
	expectReaderAtFailure := func(name string, data []byte, declaredSize int64, id age.Identity) {
		t.Helper()
		if _, size, err := age.DecryptReaderAt(bytes.NewReader(data), declaredSize, id); err == nil {
			t.Errorf("%s: DecryptReaderAt accepted invalid structure (reported size %d)", name, size)
		}
	}

	t.Run("trailing data", func(t *testing.T) {
		appended := append(bytes.Clone(singleFile), 0x42)
		expectStreamFailure("appended byte", appended, singleID)
		// The declared size matches the actual bytes, but the layout no longer
		// authenticates as a valid STREAM message.
		expectReaderAtFailure("appended byte", appended, int64(len(appended)), singleID)
	})

	t.Run("truncation", func(t *testing.T) {
		// Multi-chunk file: two full chunks plus a short final chunk.
		plaintextSize := int64(2*specChunkSize + 500)
		plaintext := make([]byte, plaintextSize)
		rand.Read(plaintext)
		multiFile, multiID := encryptFile(t, plaintext)
		multiEncSize := int64(len(multiFile))
		finalEncSize := int64(500 + specTagSize)

		for _, cut := range []int64{1, specTagSize, finalEncSize} {
			name := fmt.Sprintf("cut %d bytes", cut)
			truncated := multiFile[:multiEncSize-cut]
			expectStreamFailure(name, truncated, multiID)
			// Honest size: the remaining structure is incomplete.
			expectReaderAtFailure(name+" honest size", truncated, int64(len(truncated)), multiID)
			// Lying size: the source ends before the declared final chunk.
			expectReaderAtFailure(name+" original size", truncated, multiEncSize, multiID)
		}

		// Truncating the single full-chunk file leaves no marked chunk at all.
		truncated := singleFile[:singleEncSize-1]
		expectStreamFailure("single chunk cut by one byte", truncated, singleID)
		expectReaderAtFailure("single chunk cut by one byte", truncated, int64(len(truncated)), singleID)
	})

	t.Run("wrong declared size", func(t *testing.T) {
		for _, delta := range []int64{-1, specTagSize, specEncChunkSize, -specEncChunkSize} {
			declared := singleEncSize + delta
			if declared <= payloadOffset(t, singleFile) {
				continue
			}
			expectReaderAtFailure(fmt.Sprintf("declared size %+d", delta), singleFile, declared, singleID)
		}
		// Control: the honest size authenticates and reports the right length.
		rAt, size, err := age.DecryptReaderAt(bytes.NewReader(singleFile), singleEncSize, singleID)
		if err != nil {
			t.Fatalf("control: honest size rejected: %v", err)
		}
		if size != int64(len(fullChunk)) {
			t.Errorf("control: reported size = %d, want %d", size, len(fullChunk))
		}
		out, err := io.ReadAll(io.NewSectionReader(rAt, 0, size))
		if err != nil || !bytes.Equal(out, fullChunk) {
			t.Errorf("control: random-access read does not match the original plaintext: %v", err)
		}
	})

	// Control: the untouched file remains fully readable through both paths.
	r, err := age.Decrypt(bytes.NewReader(singleFile), singleID)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := io.ReadAll(r); err != nil || !bytes.Equal(out, fullChunk) {
		t.Errorf("control: streaming read does not match the original plaintext: %v", err)
	}
}
