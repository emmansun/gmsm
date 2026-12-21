// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build (amd64 || arm64 || (riscv64 && go1.27)) && !purego

package sm4

import (
	"bytes"
	"crypto/cipher"
	"fmt"
	"testing"

	"github.com/emmansun/gmsm/internal/cpuid"
)

// gcmTailImpl describes one SM4-GCM implementation that reaches one of the
// assembly tail/partial paths (gcmSm4Enc/Dec, gcmSm4niEnc/Dec).
type gcmTailImpl struct {
	name    string
	newAEAD func(tagSize int) (cipher.AEAD, error)
	// forceSSE runs the AEAD with useAVX2 cleared so that the amd64 SSE
	// tail path is exercised on AVX2-capable CPUs.
	forceSSE bool
}

func gcmTailImpls() []gcmTailImpl {
	var impls []gcmTailImpl
	if supportsAES && supportsGFMUL {
		newAESNI := func(tagSize int) (cipher.AEAD, error) {
			c := &sm4CipherGCM{sm4CipherAsm{sm4Cipher{}, 4, 4 * BlockSize}}
			expandKeyAsm(&katKey[0], &ck[0], &c.enc[0], &c.dec[0], INST_AES)
			return cipher.NewGCMWithTagSize(c, tagSize)
		}
		impls = append(impls, gcmTailImpl{name: "aesni-gcm", newAEAD: newAESNI})
		if useAVX2 {
			impls = append(impls, gcmTailImpl{name: "aesni-gcm-sse", newAEAD: newAESNI, forceSSE: true})
		}
	}
	if cpuid.HasSM4 {
		impls = append(impls, gcmTailImpl{
			name: "sm4ni-gcm",
			newAEAD: func(tagSize int) (cipher.AEAD, error) {
				c := &sm4CipherNIGCM{sm4CipherNI{sm4Cipher{}}}
				expandKeyAsm(&katKey[0], &ck[0], &c.enc[0], &c.dec[0], INST_SM4)
				return cipher.NewGCMWithTagSize(c, tagSize)
			},
		})
	}
	impls = append(impls, gcmTailImpl{
		name: "public",
		newAEAD: func(tagSize int) (cipher.AEAD, error) {
			c, err := NewCipher(katKey)
			if err != nil {
				return nil, err
			}
			return cipher.NewGCMWithTagSize(c, tagSize)
		},
	})
	return impls
}

func gcmReference(t *testing.T, tagSize int) cipher.AEAD {
	t.Helper()
	c, err := newCipherGeneric(katKey)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithTagSize(c, tagSize)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

func fillGCMPattern(b []byte, seed byte) {
	for i := range b {
		b[i] = seed + byte(i*7) + byte(i>>1)
	}
}

// enterImpl switches the package-level CPU dispatch flags required by impl
// and restores them when the calling test finishes.
func enterImpl(t *testing.T, impl gcmTailImpl) {
	t.Helper()
	if impl.forceSSE {
		old := useAVX2
		useAVX2 = false
		t.Cleanup(func() { useAVX2 = old })
	}
}

// TestGCMShortTagTailBounds checks that short-tag GCM Seal/Open never write
// past the end of their output for plaintext lengths that hit the assembly
// tail paths.
//
// A tail block is encrypted or decrypted as a full 16-byte vector in assembly,
// so when len(plaintext)%16 + tagSize < 16 the remaining bytes of that vector
// land past the ciphertext/tag. Without a short tag they would be covered by
// the authentication tag; with NewGCMWithTagSize(12..14) they are out of
// bounds.
func TestGCMShortTagTailBounds(t *testing.T) {
	lengths := []int{
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
		16, 17, 18, 19, 31, 32, 33, 34, 47, 48, 49,
		63, 64, 65, 127, 128, 129, 130, 131,
	}
	tagSizes := []int{12, 13, 14, 15, 16}

	for _, impl := range gcmTailImpls() {
		impl := impl
		t.Run(impl.name, func(t *testing.T) {
			enterImpl(t, impl)
			for _, tagSize := range tagSizes {
				ref := gcmReference(t, tagSize)
				for _, ptLen := range lengths {
					ptLen := ptLen
					t.Run(fmt.Sprintf("tag=%d/len=%d", tagSize, ptLen), func(t *testing.T) {
						aead, err := impl.newAEAD(tagSize)
						if err != nil {
							t.Fatal(err)
						}
						nonce := make([]byte, gcmStandardNonceSize)
						fillGCMPattern(nonce, 0x11)
						aad := make([]byte, 13)
						fillGCMPattern(aad, 0x22)
						pt := make([]byte, ptLen)
						fillGCMPattern(pt, byte(ptLen))

						want := ref.Seal(nil, nonce, pt, aad)
						total := len(want)

						const canaryLen = 32
						const canaryVal = 0xA5

						// Seal appends to dst in place; put the canary right after
						// the returned slice inside the same backing array.
						sealBuf := make([]byte, total+canaryLen)
						for i := total; i < len(sealBuf); i++ {
							sealBuf[i] = canaryVal
						}
						got := aead.Seal(sealBuf[:0:total], nonce, pt, aad)
						if !bytes.Equal(got, want) {
							t.Fatalf("Seal mismatch: got %x, want %x", got, want)
						}
						for i := total; i < len(sealBuf); i++ {
							if sealBuf[i] != canaryVal {
								t.Fatalf("Seal wrote past output: byte %d of canary changed to %#02x (tagSize=%d, len(plaintext)=%d)",
									i-total, sealBuf[i], tagSize, ptLen)
							}
						}

						// Open writes the recovered plaintext; guard that buffer the
						// same way.
						openBuf := make([]byte, ptLen+canaryLen)
						for i := ptLen; i < len(openBuf); i++ {
							openBuf[i] = canaryVal
						}
						gotPT, err := aead.Open(openBuf[:0:ptLen], nonce, want, aad)
						if err != nil {
							t.Fatalf("Open failed: %v", err)
						}
						if !bytes.Equal(gotPT, pt) {
							t.Fatalf("Open mismatch: got %x, want %x", gotPT, pt)
						}
						for i := ptLen; i < len(openBuf); i++ {
							if openBuf[i] != canaryVal {
								t.Fatalf("Open wrote past output: byte %d of canary changed to %#02x (tagSize=%d, len(plaintext)=%d)",
									i-ptLen, openBuf[i], tagSize, ptLen)
							}
						}
					})
				}
			}
		})
	}
}
