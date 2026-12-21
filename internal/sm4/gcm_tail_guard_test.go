// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build !purego && (((linux || darwin) && (amd64 || arm64 || (riscv64 && go1.27))) || (windows && (amd64 || arm64)))

package sm4

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"testing"
)

const gcmGuardChildEnv = "GMSM_SM4_GCM_GUARD_PAGE_CHILD"

// TestGCMShortTagInaccessiblePages runs the boundary checks in a subprocess
// because a fault on an inaccessible page is fatal to the whole test binary.
// Keeping it in a child process turns a regression into a normal test failure
// with the child's crash output instead of killing unrelated tests.
func TestGCMShortTagInaccessiblePages(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestGCMShortTagInaccessiblePagesChild$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), gcmGuardChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("guard-page child failed: %v\n%s", err, out)
	}
}

// TestGCMShortTagInaccessiblePagesChild places every Seal/Open buffer directly
// against a PROT_NONE page (start and end boundary) so that any overread or
// overwrite past the slice faults immediately.
func TestGCMShortTagInaccessiblePagesChild(t *testing.T) {
	if os.Getenv(gcmGuardChildEnv) != "1" {
		t.Skip("run via TestGCMShortTagInaccessiblePages")
	}

	lengths := []int{
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
		16, 17, 18, 19, 31, 32, 33, 34, 47, 48, 49,
		127, 128, 129,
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

						for _, boundary := range []string{"Start", "End"} {
							boundary := boundary
							t.Run(boundary, func(t *testing.T) {
								guarded := func(b []byte) []byte {
									start, end := boundarySlices(t, len(b))
									if boundary == "Start" {
										copy(start, b)
										return start
									}
									copy(end, b)
									return end
								}

								src := guarded(pt)
								ad := guarded(aad)
								dst := guarded(make([]byte, len(want)))
								ct := aead.Seal(dst[:0], nonce, src, ad)
								if !bytes.Equal(ct, want) {
									t.Fatalf("Seal mismatch: got %x, want %x", ct, want)
								}

								out := guarded(make([]byte, ptLen))
								got, err := aead.Open(out[:0], nonce, ct, ad)
								if err != nil {
									t.Fatalf("Open failed: %v", err)
								}
								if !bytes.Equal(got, pt) {
									t.Fatalf("Open mismatch: got %x, want %x", got, pt)
								}
							})
						}
					})
				}
			}
		})
	}
}
