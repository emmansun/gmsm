// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build windows && (amd64 || arm64) && !purego

package sm4

import (
	"syscall"
	"testing"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procVirtualAlloc   = kernel32.NewProc("VirtualAlloc")
	procVirtualFree    = kernel32.NewProc("VirtualFree")
	procVirtualProtect = kernel32.NewProc("VirtualProtect")
)

const (
	memCommit     = 0x1000
	memReserve    = 0x2000
	memRelease    = 0x8000
	pageNoAccess  = 0x01
	pageReadWrite = 0x04
)

// boundarySlices returns two slices of size bytes: one at the start of an
// accessible region preceded by an inaccessible page, one at the end of an
// accessible region followed by an inaccessible page. Any access beyond or
// before the slice boundaries faults.
func boundarySlices(t *testing.T, size int) (start, end []byte) {
	t.Helper()
	pageSize := syscall.Getpagesize()
	needPages := 2 + (2*size+pageSize-1)/pageSize
	n := needPages * pageSize
	addr, _, err := procVirtualAlloc.Call(0, uintptr(n), memCommit|memReserve, pageReadWrite)
	if addr == 0 {
		t.Fatalf("VirtualAlloc failed: %v", err)
	}
	t.Cleanup(func() {
		procVirtualFree.Call(addr, 0, memRelease)
	})

	var old uint32
	if r, _, err := procVirtualProtect.Call(addr, uintptr(pageSize), pageNoAccess, uintptr(unsafe.Pointer(&old))); r == 0 {
		t.Fatalf("VirtualProtect low failed: %v", err)
	}
	if r, _, err := procVirtualProtect.Call(addr+uintptr(n-pageSize), uintptr(pageSize), pageNoAccess, uintptr(unsafe.Pointer(&old))); r == 0 {
		t.Fatalf("VirtualProtect high failed: %v", err)
	}

	var base unsafe.Pointer
	*(*uintptr)(unsafe.Pointer(&base)) = addr
	b := unsafe.Slice((*byte)(base), n)
	return b[pageSize : pageSize+size : pageSize+size],
		b[n-pageSize-size : n-pageSize : n-pageSize]
}
