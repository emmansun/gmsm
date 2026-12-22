// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build (linux || darwin) && (amd64 || arm64 || (riscv64 && go1.27)) && !purego

package sm4

import (
	"syscall"
	"testing"
)

// boundarySlices returns two slices of size bytes: one at the start of an
// accessible region preceded by an inaccessible page, one at the end of an
// accessible region followed by an inaccessible page. Any access beyond or
// before the slice boundaries faults.
func boundarySlices(t *testing.T, size int) (start, end []byte) {
	t.Helper()
	pageSize := syscall.Getpagesize()
	needPages := 2 + (2*size+pageSize-1)/pageSize
	b, err := syscall.Mmap(0, 0, needPages*pageSize, syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatalf("mmap failed: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Munmap(b) })
	if err := syscall.Mprotect(b[:pageSize], syscall.PROT_NONE); err != nil {
		t.Fatalf("mprotect low failed: %v", err)
	}
	if err := syscall.Mprotect(b[len(b)-pageSize:], syscall.PROT_NONE); err != nil {
		t.Fatalf("mprotect high failed: %v", err)
	}
	return b[pageSize : pageSize+size : pageSize+size],
		b[len(b)-pageSize-size : len(b)-pageSize : len(b)-pageSize]
}
