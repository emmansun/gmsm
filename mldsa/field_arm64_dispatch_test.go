// Copyright 2026 Sun Yimin. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package mldsa

import (
	"testing"

	"github.com/emmansun/gmsm/internal/asmcheck"
)

// TestNEONRDMKernelsAreDispatched keeps the FEAT_RDM instructions in
// field_arm64.s in sync with the runtime dispatch in field_arm64.go. It runs on
// every architecture because it only reads the sources: a kernel that starts
// using SQRDMLAH without being gated on useASIMDRDM would otherwise only show
// up as a SIGILL on an ARMv8.0 machine.
func TestNEONRDMKernelsAreDispatched(t *testing.T) {
	problems, err := asmcheck.CheckFEATRDMDispatch("field_arm64.s", "field_arm64.go", "useASIMDRDM")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}
